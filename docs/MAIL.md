# Mail compatibility lab

Open **Services → Test mail** in the disposable dashboard or run `python -m pr0tect mail-demo`. Neither path takes a destination, mailbox or message. The check starts a temporary issuer, three IPv4 loopback endpoints and a [TCP relay](TRANSPORT.md). The test clients verify the generated certificate for localhost. No external delivery, account change or mail storage occurs.

<img src="images/wizard/mail-mobile.png" width="320" alt="Mail checks showing SMTP command refusals, queue recovery and mailbox timings">

## Linux acceptance

On December 14, Python's smtplib, imaplib and poplib completed the following exchanges with synthetic servers through the relay. The dashboard test ran twice at each of 320, 390 and 1,440 pixels in Chromium.

| Protocol | Supported path | Verified result |
| --- | --- | --- |
| SMTP | EHLO, STARTTLS, new EHLO, envelope and DATA | Rejected mail before TLS and before a new greeting, a premature recipient and a repeated upgrade. One synthetic message entered the queue. |
| IMAP | Implicit TLS, login, read-only EXAMINE and FETCH | One message with the expected UID and size |
| POP3 | Implicit TLS, login, STAT and UIDL | One message with the expected size and unique identifier |

The client measures connection through login and a separate metadata sync. The dashboard shows individual run times, which cannot predict production performance. The fixture counts accepted messages and simulates an age above 60 seconds before clearing the queue. [Automated tests](../scripts/test_mail_lab.py) verify the eight-entry limit, rejection of a ninth entry and refusal of an unrelated issuer before SMTP delivery.

The relay records connection counters only. It does not terminate TLS or examine mailbox data. Queue state comes from the fixture. The SMTP server discards bounded DATA lines as it reads them. The mailbox endpoints implement fixed exchanges with temporary credentials. External providers, real queues, mailbox content sync, additional authentication modes, IMAP STARTTLS, POP3 STLS and implicit SMTP TLS remain unverified.
