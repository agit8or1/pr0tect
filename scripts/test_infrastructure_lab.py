import json
import unittest
from pr0tect import infrastructure_lab as lab


class Infrastructure(unittest.IsolatedAsyncioTestCase):
    async def test_independent_sessions(self):
        result = await lab.demo()
        self.assertEqual(result['visibility'],'transport metadata only')
        for kind,count in [('ldap',2),('mqtt',4),('snmp',1)]:
            item = result[kind]
            self.assertEqual(item['denied'],1)
            self.assertEqual(item['frames'],count)
            self.assertEqual(item['origin_datagrams' if kind=='snmp' else 'origin_sessions'],1)
        self.assertNotIn('lab',json.dumps(result))

    def test_wire_lengths_and_identifiers(self):
        for packet in (lab.GET,lab.RESPONSE,*(v for pair in lab.LDAP+lab.MQTT for v in pair if v)):
            self.assertEqual(packet[1],len(packet)-2)
        bind,response = lab.LDAP[0]
        self.assertEqual(bind[2:5],response[2:5])
        self.assertEqual(response[7:10],bytes.fromhex('0a0100'))
        self.assertEqual(lab.GET[12:15],lab.RESPONSE[12:15])
        self.assertEqual(lab.RESPONSE[-3:],bytes.fromhex('430164'))
        publish,ack = lab.MQTT[1]
        self.assertEqual(publish[7:9],ack[2:])

    async def test_unknown_datagrams_are_silent(self):
        agent = lab.Agent()
        replies = []
        class Capture:
            def sendto(self,data,peer):
                replies.append(data)
        agent.connection_made(Capture())
        agent.datagram_received(lab.GET[:-1],None)
        self.assertEqual(replies,[])
        agent.datagram_received(lab.GET,None)
        self.assertEqual(replies,[lab.RESPONSE])
