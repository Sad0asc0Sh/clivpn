//go:build !linux

package collector

import "errors"

type packetSocket interface {
	Read(buf []byte) (int, error)
	SetPorts(ports []uint16) error
	Close() error
}

func openSocket(ports []uint16) (packetSocket, error) {
	return nil, errors.New("the passive AF_PACKET collector requires Linux")
}

func openSocketWithInterface(ports []uint16, ifaceName string) (packetSocket, error) {
	return openSocket(ports)
}
