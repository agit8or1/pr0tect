"""Offline delivery into the disposable Clientst0r PSA database only."""
from django.db import connection,models,transaction
from core.models import Organization
from psa.models import Ticket,TicketComment
from pr0tect.clientst0r import plan
from pr0tect.coverage import fingerprint
from pr0tect.profile import Invalid


class Receipt(models.Model):
    channel = models.CharField(max_length=64)
    seq = models.BigIntegerField()
    incident = models.CharField(max_length=64)
    ticket = models.ForeignKey(Ticket,on_delete=models.PROTECT)

    class Meta:
        app_label = 'psa'
        unique_together = [('channel','seq')]


def deliver(inv,conn,organization,*,queue,priority,category,status):
    if connection.vendor!='sqlite' or connection.settings_dict['NAME']!=':memory:':
        raise Invalid('Only a disposable local PSA is supported.')
    channel = fingerprint([inv.tenant,conn])
    with transaction.atomic():
        org = Organization.objects.select_for_update().get(pk=organization)
        last = Receipt.objects.filter(channel=channel).order_by('-seq').first()
        page = plan(inv,conn,last.seq if last else 0)
        if page['organization']!=org.pk or status.is_terminal or status.requires_signoff:
            raise Invalid('Review the customer and initial ticket status.')
        for step in page['steps']:
            ref = step['incident']
            prior = Receipt.objects.filter(channel=channel,incident=ref).order_by('-seq').first()
            if step['kind']=='open' and not prior:
                ticket = Ticket(organization=org,ticket_number='PR0-'+ref[:28],
                                subject='[TEST] pr0tect '+page['service'],visibility='staff',
                                client_can_view=False,queue=queue,priority=priority,
                                ticket_type=category,source="monitoring",status=status,custom_fields={'pr0tect':ref})
                Ticket.objects.bulk_create([ticket])
            elif prior and step['kind']!='open':
                ticket = Ticket.objects.select_for_update().get(pk=prior.ticket_id,organization=org)
                if (ticket.custom_fields.get('pr0tect')!=ref or ticket.client_can_view
                        or ticket.visibility!='staff'):
                    raise Invalid('Ticket scope changed.')
            else:
                raise Invalid('Inconsistent incident history.')
            # Leave resolution and sign-off to the technician, including after recovery.
            ticket.custom_fields = {**ticket.custom_fields,'pr0tect_state':step['kind'],
                                    'pr0tect_severity':step['severity']}
            ticket.save(update_fields=['custom_fields','updated_at'])
            TicketComment.objects.bulk_create([TicketComment(ticket=ticket,is_internal=True,
                is_system=True,body=f"[TEST] pr0tect {step['kind']} ({step['severity']}) at {step['occurred']}")])
            Receipt.objects.create(channel=channel,incident=ref,seq=step['seq'],ticket=ticket)
        return len(page['steps']),page['more']
