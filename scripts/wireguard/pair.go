// Two userspace test peers in an isolated container. No host TUN or routes.
package main

import (
    "bytes"
    "crypto/ecdh"
    "crypto/rand"
    "fmt"
    "net/netip"
    "os"
    "time"

    "golang.zx2c4.com/wireguard/conn"
    "golang.zx2c4.com/wireguard/device"
    "golang.zx2c4.com/wireguard/tun/netstack"
)

func check(err error) {
    if err != nil {
        panic("isolated WireGuard fixture failed")
    }
}

func peer(addr, remote netip.Addr, port int, key *ecdh.PrivateKey, other *ecdh.PublicKey, client bool) (*device.Device, *netstack.Net) {
    nic, stack, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1280)
    check(err)
    d := device.NewDevice(nic, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
    cfg := fmt.Sprintf("private_key=%x\nlisten_port=%d\npublic_key=%x\nallowed_ip=%s/32\n", key.Bytes(), port, other.Bytes(), remote)
    if client {
        cfg += "endpoint=127.0.0.1:18551\n"
    }
    check(d.IpcSet(cfg))
    check(d.Up())
    return d, stack
}

func main() {
    interfaces, err := os.ReadDir("/sys/class/net")
    check(err)
    if len(interfaces) != 1 || interfaces[0].Name() != "lo" || os.Geteuid() == 0 {
        panic("requires a disposable network namespace")
    }
    a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
    first, err := ecdh.X25519().GenerateKey(rand.Reader)
    check(err)
    second, err := ecdh.X25519().GenerateKey(rand.Reader)
    check(err)
    server, sn := peer(a, b, 18550, first, second.PublicKey(), false)
    defer server.Close()
    client, cn := peer(b, a, 18552, second, first.PublicKey(), true)
    defer client.Close()
    dst := netip.AddrPortFrom(a, 9900)
    listener, err := sn.ListenUDPAddrPort(dst)
    check(err)
    defer listener.Close()
    sender, err := cn.DialUDPAddrPort(netip.AddrPortFrom(b, 9901), dst)
    check(err)
    defer sender.Close()
    deadline := time.Now().Add(12*time.Second)
    check(listener.SetDeadline(deadline))
    check(sender.SetDeadline(deadline))
    challenge := make([]byte, 64)
    _, err = rand.Read(challenge)
    check(err)
    _, err = sender.Write(challenge)
    check(err)
    data := make([]byte, 128)
    n, from, err := listener.ReadFrom(data)
    check(err)
    if !bytes.Equal(data[:n], challenge) {
        panic("fixture content mismatch")
    }
    _, err = listener.WriteTo(data[:n], from)
    check(err)
    n, err = sender.Read(data)
    check(err)
    if !bytes.Equal(data[:n], challenge) {
        panic("fixture response mismatch")
    }
    fmt.Println("WireGuard synthetic end-to-end round trip verified")
}
