// Package xrpanel — subscription-replacement config loaded from the DB
// (relay_config.go).
//
// LoadRelayConfig is the single place that turns stored relay state into
// the pure RelayConfig subreplace.go consumes. Only deployed (and, for
// rules, enabled) bindings/rules produce mappings; a pending or failed
// row never rewrites a subscription. Whole-server bindings map the
// landing address to the relay address for every port (TargetPort 0);
// single-port rules map the landing address to the relay address only
// for their target service port, and rewrite the port to the relay
// listen port. The stored XRRelayConfig row (id 1) holds the master
// AutoReplace switch (default true) and the manual display-address
// override.
package xrpanel

import (
	"errors"
	"strings"

	"gorm.io/gorm"
)

// LoadRelayConfig reads the stored policy and the deployed relay rows and
// returns the RelayConfig the subscription generators must apply. A nil
// or missing DB, or a missing config row, yields the default (auto-replace
// on, no override, no mappings) rather than an error, so subscriptions
// never break because the relay tables are absent.
func LoadRelayConfig(db *gorm.DB) RelayConfig {
	cfg := RelayConfig{AutoReplace: true}
	if db == nil {
		return cfg
	}
	var stored XRRelayConfig
	if err := db.First(&stored, 1).Error; err == nil {
		cfg.AutoReplace = stored.AutoReplace
		cfg.DisplayAddressOverride = stored.DisplayAddressOverride
		cfg.PanelDomain = stored.PanelDomain
	}
	if !cfg.AutoReplace {
		return cfg
	}
	var bindings []XRRelayBinding
	if err := db.Where("status = ?", StatusDeployed).Find(&bindings).Error; err == nil {
		for _, b := range bindings {
			relay, err1 := loadServerByID(db, b.RelayID)
			landing, err2 := loadServerByID(db, b.LandingID)
			if err1 != nil || err2 != nil {
				continue
			}
			cfg.Mappings = append(cfg.Mappings, RelayMapping{
				NodeAddress: landing.Address, RelayAddress: relayAddress(cfg, relay),
				Kind: RelayWholeServer, Enabled: true,
			})
		}
	}
	var rules []XRRelayRule
	if err := db.Where("status = ? AND enabled = ?", StatusDeployed, true).Find(&rules).Error; err == nil {
		for _, r := range rules {
			relay, err1 := loadServerByID(db, r.RelayID)
			landing, err2 := loadServerByID(db, r.LandingID)
			if err1 != nil || err2 != nil {
				continue
			}
			cfg.Mappings = append(cfg.Mappings, RelayMapping{
				NodeAddress: landing.Address, RelayAddress: relayAddress(cfg, relay),
				EntryPort: r.ListenPort, TargetPort: r.TargetPort,
				Kind: RelaySinglePort, Enabled: true,
			})
		}
	}
	return cfg
}

// relayAddress is the address a mapping shows for the relay entry: the
// configured panel domain when set (one address for every relayed node),
// otherwise the relay server's own address.
func relayAddress(cfg RelayConfig, relay *XRServer) string {
	if d := strings.TrimSpace(cfg.PanelDomain); d != "" {
		return d
	}
	return relay.Address
}

func loadServerByID(db *gorm.DB, id int) (*XRServer, error) {
	var row XRServer
	if err := db.First(&row, id).Error; err != nil {
		return nil, err
	}
	if row.Address == "" {
		return nil, errors.New("xrpanel: server has no address")
	}
	return &row, nil
}

// GetRelayConfig returns the stored policy row, creating the default
// (auto-replace on) when none exists yet.
func (s *Service) GetRelayConfig() (*XRRelayConfig, error) {
	var row XRRelayConfig
	if err := s.DB.First(&row, 1).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			row = XRRelayConfig{Id: 1, AutoReplace: true}
			if err := s.DB.Create(&row).Error; err != nil {
				return nil, err
			}
			return &row, nil
		}
		return nil, err
	}
	return &row, nil
}

// RelayConfigInput is the write shape for the policy row. All fields
// are pointers so a partial save (e.g. toggling only AutoReplace)
// does not clear a previously stored override or domain — the old
// plain-string DisplayAddressOverride had exactly that bug.
type RelayConfigInput struct {
	AutoReplace            *bool   `json:"autoReplace"`
	DisplayAddressOverride *string `json:"displayAddressOverride"`
	PanelDomain            *string `json:"panelDomain"`
}

// SetRelayConfig stores the policy row (id 1, created on first write).
func (s *Service) SetRelayConfig(in *RelayConfigInput) (*XRRelayConfig, error) {
	row, err := s.GetRelayConfig()
	if err != nil {
		return nil, err
	}
	if in.AutoReplace != nil {
		row.AutoReplace = *in.AutoReplace
	}
	if in.DisplayAddressOverride != nil {
		row.DisplayAddressOverride = strings.TrimSpace(*in.DisplayAddressOverride)
	}
	if in.PanelDomain != nil {
		row.PanelDomain = strings.TrimSpace(*in.PanelDomain)
	}
	if err := s.DB.Save(row).Error; err != nil {
		return nil, err
	}
	return row, nil
}
