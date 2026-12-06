from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel

def run():
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink)
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
    s1 = net.addSwitch('s1', protocols='OpenFlow13')
    s2 = net.addSwitch('s2', protocols='OpenFlow13')
    s3 = net.addSwitch('s3', protocols='OpenFlow13')
    hosts = [net.addHost('h%d' % i, ip='10.0.0.%d/24' % i) for i in range(1, 7)]
    net.addLink(s1, s2, bw=100, delay='5ms')
    net.addLink(s1, s3, bw=100, delay='5ms')
    for h in hosts[:3]:
        net.addLink(h, s2, bw=50, delay='2ms')
    for h in hosts[3:]:
        net.addLink(h, s3, bw=50, delay='2ms')
    net.start()
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    run()
