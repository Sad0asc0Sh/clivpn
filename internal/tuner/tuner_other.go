//go:build !linux

package tuner

import "os"

type stubBackend struct{}

func newOSBackend() Backend { return stubBackend{} }

func (stubBackend) Supported() bool                  { return false }
func (stubBackend) ReadParam(string) (string, error) { return "", ErrUnsupportedOS }
func (stubBackend) WriteParam(string, string) error  { return ErrUnsupportedOS }
func (stubBackend) AvailableCC() ([]string, error)   { return nil, ErrUnsupportedOS }
func (stubBackend) Modprobe(string) error            { return ErrUnsupportedOS }
func (stubBackend) ReadFile(string) ([]byte, error)  { return nil, ErrUnsupportedOS }
func (stubBackend) WriteFile(string, []byte, os.FileMode) error {
	return ErrUnsupportedOS
}
func (stubBackend) RemoveFile(string) error  { return ErrUnsupportedOS }
func (stubBackend) ApplySystem(string) error { return ErrUnsupportedOS }
