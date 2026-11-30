package main

import (
	adaptix "github.com/Adaptix-Framework/axc2"

	lib "adaptix_ag_beacon_lib"
)

// InitPlugin is the only symbol the teamserver looks up in this .so.
// All agent logic lives in the shared adaptix_ag_beacon_lib module, so the
// native and the java extenders stay in lockstep.
func InitPlugin(ts any, moduleDir string, watermark string) adaptix.PluginAgent {
	return lib.NewAgent(ts, moduleDir, watermark)
}
