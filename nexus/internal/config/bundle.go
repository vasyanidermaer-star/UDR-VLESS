package config

// Bundle is a one-time credential envelope for a trusted private channel.
type Bundle struct {
	Profile     Profile `json:"profile"`
	CA          []byte  `json:"ca,omitempty"`
	Certificate []byte  `json:"certificate,omitempty"`
	Secret      []byte  `json:"secret"`
	Replace     bool    `json:"replace,omitempty"`
}
