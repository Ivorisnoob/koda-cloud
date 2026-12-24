// Package limits holds the account limits that come from plans in the
// server's configuration, and the in-memory rate limits.
//
// Limits live in server configuration (CLAUDE.md invariant 5). The apps and
// core/ never check a plan; they read what GET /v1/account answers.
package limits

import (
	"fmt"
	"regexp"

	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// Plan is one plan's limits.
type Plan struct {
	Devices              int  `yaml:"devices" json:"devices"`
	RestoreDays          int  `yaml:"restore_days" json:"restore_days"`
	BlobMB               int  `yaml:"blob_mb" json:"blob_mb"`
	SyncMB               int  `yaml:"sync_mb" json:"sync_mb"`
	RoomSize             int  `yaml:"room_size" json:"room_size"`
	OpenRooms            int  `yaml:"open_rooms" json:"open_rooms"`
	ServerSmartFeatures  bool `yaml:"server_smart_features" json:"server_smart_features"`
	UploadAlertsChannels int  `yaml:"upload_alerts_channels" json:"upload_alerts_channels"`
	// Friends is how many friends an account can have, SharedPlaylists how
	// many shared playlists it can own (spec/v1/friends.md).
	Friends         int `yaml:"friends" json:"friends"`
	SharedPlaylists int `yaml:"shared_playlists" json:"shared_playlists"`
}

// NewPlan is what a configured plan starts from: the limits that came after
// the first release have a default, so an older configuration keeps working.
func NewPlan() Plan { return Plan{Friends: 200, SharedPlaylists: 20} }

// The most a plan may allow. An account's friends are listed and told of
// changes one by one, so these stay far below maxLimit.
const (
	maxFriends         = 5000
	maxSharedPlaylists = 1000
)

// PlanFields lists the configuration keys of a plan.
var PlanFields = []string{"devices", "restore_days", "blob_mb", "sync_mb", "room_size", "open_rooms", "server_smart_features", "upload_alerts_channels", "friends", "shared_playlists"}

// maxLimit keeps every configured limit far inside the wire types.
const maxLimit = 1 << 30

// Validate checks a plan's values.
func (p Plan) Validate() error {
	if p.Devices < 1 || p.Devices > chain.MaxActiveDevices {
		return fmt.Errorf("devices must be between 1 and %d", chain.MaxActiveDevices)
	}
	for name, v := range map[string]int{
		"devices": p.Devices, "restore_days": p.RestoreDays, "blob_mb": p.BlobMB, "sync_mb": p.SyncMB,
		"room_size": p.RoomSize, "open_rooms": p.OpenRooms, "upload_alerts_channels": p.UploadAlertsChannels,
	} {
		if v < 0 || v > maxLimit {
			return fmt.Errorf("%s must be between 0 and %d", name, maxLimit)
		}
	}
	if p.Friends < 0 || p.Friends > maxFriends {
		return fmt.Errorf("friends must be between 0 and %d", maxFriends)
	}
	if p.SharedPlaylists < 0 || p.SharedPlaylists > maxSharedPlaylists {
		return fmt.Errorf("shared_playlists must be between 0 and %d", maxSharedPlaylists)
	}
	return nil
}

// SyncBytes is the sync storage limit in bytes.
func (p Plan) SyncBytes() int64 { return int64(p.SyncMB) * 1024 * 1024 }

// Wire returns the plan as sent to apps.
func (p Plan) Wire() *cloudv1.Limits {
	return &cloudv1.Limits{
		Devices:              uint32(p.Devices),
		RestoreDays:          uint32(p.RestoreDays),
		BlobBytes:            uint64(p.BlobMB) * 1024 * 1024,
		SyncBytes:            uint64(p.SyncBytes()),
		RoomSize:             uint32(p.RoomSize),
		OpenRooms:            uint32(p.OpenRooms),
		ServerSmartFeatures:  p.ServerSmartFeatures,
		UploadAlertsChannels: uint32(p.UploadAlertsChannels),
		Friends:              uint32(p.Friends),
		SharedPlaylists:      uint32(p.SharedPlaylists),
	}
}

// Plans is the configured set of plans.
type Plans struct {
	Default string
	ByName  map[string]Plan
}

var planName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ValidPlanName reports whether name may name a plan.
func ValidPlanName(name string) bool {
	return name != "default" && planName.MatchString(name)
}

// DefaultPlans is used when the configuration names no plans: the example
// in docs/server.md.
func DefaultPlans() Plans {
	return Plans{
		Default: "free",
		ByName: map[string]Plan{
			"free": {Devices: 3, RestoreDays: 7, BlobMB: 50, SyncMB: 50, RoomSize: 2, OpenRooms: 1, Friends: 200, SharedPlaylists: 20},
			"pro":  {Devices: 10, RestoreDays: 365, BlobMB: 1000, SyncMB: 500, RoomSize: 20, OpenRooms: 5, ServerSmartFeatures: true, UploadAlertsChannels: 500, Friends: 200, SharedPlaylists: 20},
		},
	}
}

// Validate checks the set.
func (p Plans) Validate() error {
	if len(p.ByName) == 0 {
		return fmt.Errorf("plans: at least one plan is needed")
	}
	for name, plan := range p.ByName {
		if !ValidPlanName(name) {
			return fmt.Errorf("plans: %q is not a valid plan name", name)
		}
		if err := plan.Validate(); err != nil {
			return fmt.Errorf("plans.%s: %w", name, err)
		}
	}
	if _, ok := p.ByName[p.Default]; !ok {
		return fmt.Errorf("plans: default plan %q is not defined", p.Default)
	}
	return nil
}

// For returns the plan an account is on. An account with no plan, or with a
// plan the configuration no longer defines, gets the default: losing a plan
// changes limits and never deletes data (CLAUDE.md invariant 11).
func (p Plans) For(name string) (string, Plan) {
	if plan, ok := p.ByName[name]; ok && name != "" {
		return name, plan
	}
	return p.Default, p.ByName[p.Default]
}

// ReadOnly reports whether the device at position (0-based, in the order
// devices were added and still active) is over the device limit. Such a
// device may pull but not push; it is never removed (invariant 11).
func ReadOnly(position int, plan Plan) bool {
	return position >= plan.Devices
}
