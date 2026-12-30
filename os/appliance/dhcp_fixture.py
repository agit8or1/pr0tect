"""Loopback-only Ethernet DHCP server for the isolated QEMU test."""
import socket,struct,threading
IP=lambda text:socket.inet_aton(text)
def checksum(b):
 if len(b)%2:b+=b'\0'
 total=sum(struct.unpack('!'+str(len(b)//2)+'H',b))
 while total>>16:total=(total&65535)+(total>>16)
 return (~total)&65535
def service(ready,server_port,guest_port):
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
  sock.bind(('127.0.0.1',server_port));ready.set()
  while True:
   frame,peer=sock.recvfrom(4096)
   if peer!=('127.0.0.1',guest_port) or frame[12:14]!=b'\x08\x00' or len(frame)<282:continue
   ihl=(frame[14]&15)*4
   if frame[23]!=17 or struct.unpack('!HH',frame[14+ihl:18+ihl])!=(68,67):continue
   packet=frame[22+ihl:]
   if len(packet)<244 or packet[236:240]!=b'\x63\x82\x53\x63':continue
   d={};i=240
   while i<len(packet):
    code=packet[i];i+=1
    if code==255:break
    if code==0:continue
    if i>=len(packet):break
    n=packet[i];i+=1;d[code]=packet[i:i+n];i+=n
   kind=d.get(53)
   if kind not in (b'\x01',b'\x03'):continue
   print('Synthetic DHCP '+('DISCOVER' if kind==b'\x01' else 'REQUEST'),flush=True)
   payload=bytearray(236);payload[0:4]=b'\x02\x01\x06\x00';payload[4:8]=packet[4:8]
   payload[10:12]=packet[10:12];payload[16:20]=IP('192.0.2.15');payload[20:24]=IP('192.0.2.1');payload[28:44]=packet[28:44]
   payload+=b'\x63\x82\x53\x63'
   for code,value in [(53,b'\x02' if kind==b'\x01' else b'\x05'),(54,IP('192.0.2.1')),(1,IP('255.255.255.0')),(3,IP('192.0.2.1')),(51,struct.pack('!I',3600))]:
    payload+=bytes([code,len(value)])+value
   payload+=b'\xff';payload+=b'\0'*max(0,300-len(payload))
   udp=struct.pack('!HHHH',67,68,8+len(payload),0)+payload
   header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,0,64,17,0,IP('192.0.2.1'),IP('255.255.255.255'))
   header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
   sock.sendto(b'\xff'*6+bytes.fromhex('5254000021aa0800')+header+udp,peer)
def start(server_port=19445,guest_port=19446):
 ready=threading.Event();threading.Thread(target=service,args=(ready,server_port,guest_port),daemon=True).start();assert ready.wait(5)
