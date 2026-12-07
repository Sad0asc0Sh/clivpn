//go:build windows

package daemon

import "os"

func sighupSignalChannel() (<-chan os.Signal, func()) {
	return nil, func() {}
}
