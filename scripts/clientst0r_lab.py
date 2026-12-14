"""In-memory Clientst0r ORM exercise, without production settings, signals or tasks."""
import django
from django.apps import AppConfig
from django.conf import settings


class Core(AppConfig):
    name = 'core'


class PSA(AppConfig):
    name = 'psa'


settings.configure(INSTALLED_APPS=['django.contrib.contenttypes','django.contrib.auth',
                  '__main__.Core','__main__.PSA'],USE_TZ=True,SECRET_KEY='disposable',
                  DATABASES={'default':dict(ENGINE='django.db.backends.sqlite3',NAME=':memory:')},
                  EMAIL_BACKEND='django.core.mail.backends.dummy.EmailBackend')
django.setup()
from django.db import connection,models
from core.models import Organization
from psa.models import Ticket,TicketComment,TicketPriority,TicketType,Queue,TicketStatus

tables = [Organization,TicketPriority,TicketType,Queue,TicketStatus,Ticket,TicketComment]
from adapters.clientst0r import Receipt,deliver
from pr0tect.clientst0r import route
from pr0tect.profile import Invalid
import test_connect
import unittest
from unittest.mock import patch

# Only unused nullable relations point to apps outside this fixture.
tables.append(Receipt)
with connection.schema_editor() as schema:
    empty = set()
    for model in tables:
        for field in model._meta.local_fields:
            if field.is_relation and field.remote_field.model not in tables:
                if not field.null:
                    raise RuntimeError(field.name)
                other = field.remote_field.model
                if isinstance(other,str):
                    app,name = other.split('.')
                    other = type(name,(models.Model,),{'__module__':app+'.models',
                                 'Meta':type('Meta',(),dict(app_label=app))})
                empty.add(other._meta.db_table)
    for table in empty:
        schema.execute('CREATE TABLE '+schema.quote_name(table)+' (id INTEGER PRIMARY KEY)')
    for model in tables:
        schema.create_model(model)


class Delivery(unittest.TestCase):
    def test_delivery(self):
        case = test_connect.ConnectTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        org,other = Organization.objects.bulk_create([Organization(name=n,slug=n) for n in ('north','south')])
        scope = case.inv,'portal',case.conn
        route(*scope,org.pk,route(*scope,org.pk)['approval'])
        def create(model):
            return model.objects.create(name='Test',slug='test')
        options = dict(queue=create(Queue),category=create(TicketType),status=create(TicketStatus),
                       priority=TicketPriority.objects.create(name='Test',code='P2'))
        def run(customer=org):
            return deliver(case.inv,case.conn,customer.pk,**options)
        for i,kind in enumerate(('raised','raised','updated','resolved')):
            event = case.packet(type='alert.'+kind,occurred_at=case.now-9+i)
            self.assertEqual(case.submit(event),'accepted')
            self.assertEqual(case.submit(event),'duplicate')
        with self.assertRaises(Invalid):
            run(other)
        with patch.object(Receipt.objects,'create',side_effect=RuntimeError),self.assertRaises(RuntimeError):
            run()
        self.assertEqual(Ticket.objects.count(),0)
        self.assertEqual(run(),(4,False))
        self.assertEqual(run(),(0,False))
        ticket = org.native_psa_tickets.get()
        self.assertEqual(ticket.custom_fields['pr0tect_state'],'recovery_note')
        self.assertEqual(ticket.comments.filter(is_internal=True).count(),4)
        self.assertIn('recovery_note',ticket.comments.order_by('pk').last().body)
        case.submit(case.packet(occurred_at=case.now-2))
        case.submit(case.packet(data=dict(alert_id='second',severity='medium')))
        Ticket.objects.filter(pk=ticket.pk).update(client_can_view=True)
        with self.assertRaises(Invalid):
            run()
        Ticket.objects.filter(pk=ticket.pk).update(client_can_view=False)
        self.assertEqual(run(),(2,False))
        ticket.refresh_from_db()
        self.assertEqual(ticket.custom_fields['pr0tect_state'],'reopen')
        self.assertEqual(org.native_psa_tickets.count(),2)
        self.assertFalse(other.native_psa_tickets.exists())


if __name__=='__main__':
    unittest.main()
