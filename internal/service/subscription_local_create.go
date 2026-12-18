package service

import (
	"errors"
	"time"

	"aravpn/internal/controlstore"
)

// CreateLocalSubscription issues a catalog to an existing account. Unlike
// provision, create may include other panels' ingresses and must not allocate
// a primary device. Resolve all routes before the single catalog insert.
func (s *Service) CreateLocalSubscription(accountID, name string, limitsBytes *int64, ttl time.Duration, inputs []SubscriptionInput, maxDevices *int, edge string, ruPort int) (*controlstore.Subscription, string, error) {
	if ruPort < 1 || ruPort > 65535 {
		return nil, "", errors.New("VALIDATION_FAILED: задайте порт ARA_LOCAL_SUB_RU_PORT от 1 до 65535 / set ARA_LOCAL_SUB_RU_PORT to a port from 1 to 65535")
	}
	st, err := s.OpenControlStore()
	if err != nil {
		return nil, "", err
	}
	defer st.Close()
	allLocal := true
	for _, p := range inputs {
		if p.Kind == "transit" && p.EdgeNodeID != edge || p.Kind != "transit" && p.NodeID != edge {
			allLocal = false
			break
		}
	}
	var profiles []controlstore.SubscriptionProfile
	if allLocal {
		profiles, err = s.resolveLocalProfiles(st, inputs, edge, ruPort)
	} else {
		// Preserve create's ordinary grant checks and implicit transit paths.
		// Assign the local port before REALITY checks the listener mapping.
		profiles, err = s.resolveSubscriptionProfilesFor(st, inputs, false)
		if err == nil {
			for i, p := range profiles {
				if p.Kind == "direct" && p.NodeID == edge {
					profiles[i].RoutePort = ruPort
				}
			}
			err = s.checkProfileConnections(profiles)
		}
	}
	if err != nil {
		return nil, "", err
	}
	if err := st.ValidateDirectPort(edge, ruPort); err != nil {
		return nil, "", err
	}
	return st.CreateSubscriptionWithProfiles(accountID, name, s.PanelID(), limitsBytes, ttl, maxDevices, profiles)
}
