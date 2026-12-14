"""Supplemental local timing for the synthetic workload. No live listener or target input."""
import asyncio
from contextvars import ContextVar
from contextlib import suppress
import gc
import hashlib
from pathlib import Path
import time
from unittest.mock import patch

import capacity_lab as lab
from pr0tect import gateway

CURRENT = ContextVar('timing')
SERVE = lab.serve_gateway
FORWARD = gateway.forward


class Profile(lab.ObservedGateway):
    def reset(self):
        super().reset()
        self.traces = {}
        self.stalls = []
        self.samples = {key: [] for key in ('inspect', 'upstream', 'audit', 'event_loop', 'gc')}

    async def start(self):
        await super().start()
        inspect = self.monitor.inspect

        def timed_inspect(*args, **kwargs):
            CURRENT.get()['inspection'] = time.monotonic()
            start = time.perf_counter_ns()
            result = inspect(*args, **kwargs)
            CURRENT.get()['inspected'] = time.monotonic()
            self.sample('inspect', start)
            return result

        self.monitor.inspect = timed_inspect

    def sample(self, key, start):
        self.samples[key].append((time.perf_counter_ns() - start) / 1e6)

    async def _one(self,reader,writer,*args):
        item = dict(port=writer.get_extra_info('peername')[1])
        token = CURRENT.set(item)
        try:
            return await super()._one(reader,writer,*args)
        finally:
            CURRENT.reset(token)

    def trace(self):
        return self.traces,self.stalls

    async def record_request(self, metadata):
        item = CURRENT.get()
        item['audit'] = time.monotonic()
        start = time.perf_counter_ns()
        result = await super().record_request(metadata)
        item['committed'] = time.monotonic()
        self.traces.setdefault(item.pop('port'),[]).append(item)
        self.sample('audit', start)
        return result

    def report(self):
        stats = super().report()
        stats['timing_ms'] = {
            name: dict(n=len(series), percentiles=lab.quantiles(series), maximum=round(max(series), 3))
            for name, series in self.samples.items() if series
        }
        stats['instrumented'] = True
        stats['tail_sha256'] = hashlib.sha256(Path(__file__).with_name('capacity_tail.py').read_bytes()).hexdigest()
        stats['profile_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        return stats

    async def clock(self):
        while True:
            start = time.perf_counter_ns()
            due = time.monotonic()+.01
            await asyncio.sleep(.01)
            woke = time.monotonic()
            if woke-due >= .002:
                self.stalls.append((due,woke))
            self.samples['event_loop'].append(max(0, (time.perf_counter_ns()-start) / 1e6 - 10))

    async def measure(self, *args, **kwargs):
        start = time.perf_counter_ns()
        CURRENT.get()['upstream'] = time.monotonic()
        result = await FORWARD(*args, **kwargs)
        CURRENT.get()['returned'] = time.monotonic()
        self.sample('upstream', start)
        return result

    async def watch(self, channel):
        # These hooks live inside the disposable gateway process only.
        def collect(phase, info):
            if phase == 'start':
                self.gc_start = time.perf_counter_ns()
            elif hasattr(self, 'gc_start'):
                self.sample('gc', self.gc_start)

        clock = asyncio.create_task(self.clock())
        gc.callbacks.append(collect)
        try:
            with patch.object(gateway, 'forward', self.measure):
                await COMMANDS(channel, self)
        finally:
            gc.callbacks.remove(collect)
            clock.cancel()
            with suppress(asyncio.CancelledError):
                await clock


COMMANDS = lab.commands


async def timed_commands(channel, instance):
    await instance.watch(channel)


async def timed_gateway(*args):
    with patch.object(lab, 'ObservedGateway', Profile), patch.object(lab, 'commands', timed_commands):
        await SERVE(*args)


if __name__ == '__main__':
    with patch.object(lab, 'serve_gateway', timed_gateway):
        lab.run(seconds=20, warm=5, repeats=1)
