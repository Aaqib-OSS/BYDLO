package main

// The start sequence follows libwg-go from wireguard-android and amneziawg-android
// (Apache-2.0, Copyright 2017-2022 Jason A. Donenfeld). There is no UAPI socket here.

import (
	"io"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type amneziaWG struct {
	device  *device.Device
	closing atomic.Bool
}

func (a *amneziaWG) Close() error {
	a.closing.Store(true)
	a.device.Close()
	return nil
}

func startAmneziaWG(uapi string, tunFd int, log logSink) (io.Closer, error) {
	fd, err := duplicate(tunFd)
	if err != nil {
		return nil, err
	}
	link, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		// fd may already belong to an os.File, whose finalizer closes it. Closing it here too
		// could hit an unrelated descriptor with the same number.
		return nil, err
	}
	// Verbose lines contain peer addresses and nobody reads them.
	instance := &amneziaWG{device: device.NewDevice(link, conn.NewStdNetBind(), &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   log.errorf,
	})}
	if err := instance.device.IpcSet(uapi); err != nil {
		instance.device.Close()
		return nil, err
	}
	instance.device.DisableSomeRoamingForBrokenMobileSemantics()
	if err := instance.device.Up(); err != nil {
		instance.device.Close()
		return nil, err
	}
	go func() {
		// The device closes itself when the TUN device disappears.
		<-instance.device.Wait()
		if !instance.closing.Load() {
			log("stopped")
		}
	}()
	return instance, nil
}
