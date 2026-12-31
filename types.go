package ipcheck

import "strings"

// Report describes the IP intelligence metadata returned by the endpoint
// (schema revision 3), enriched with offline address scope, optional rDNS
// hostnames, and an S-D purity grade.
type Report struct {
	IP          string       `json:"ip"`
	IPVersion   int          `json:"ipVersion,omitempty"`
	ASN         string       `json:"asn,omitempty"`
	ASName      string       `json:"asName,omitempty"`
	ASNType     string       `json:"asnType,omitempty"`
	ISP         string       `json:"isp,omitempty"`
	Domain      string       `json:"domain,omitempty"`
	CIDR        string       `json:"cidr,omitempty"`
	UsageType   string       `json:"usageType,omitempty"`
	AddressType string       `json:"addressType,omitempty"`
	CompanyType string       `json:"companyType,omitempty"`
	Country     string       `json:"country,omitempty"`
	CountryCode string       `json:"countryCode,omitempty"`
	Region      string       `json:"region,omitempty"`
	City        string       `json:"city,omitempty"`
	Zip         string       `json:"zip,omitempty"`
	Latitude    float64      `json:"latitude,omitempty"`
	Longitude   float64      `json:"longitude,omitempty"`
	Timezone    TimezoneInfo `json:"timezone,omitempty"`
	IsAbuser    bool         `json:"isAbuser,omitempty"`
	Security    SecurityInfo `json:"security,omitempty"`
	Purity      PurityInfo   `json:"purity,omitempty"`
	Sources     []string     `json:"sources,omitempty"`
	SchemaRev   int          `json:"schemaRev,omitempty"`
	Grade       string       `json:"grade,omitempty"`
	AddrScope   string       `json:"addrScope,omitempty"`
	RDNS        []string     `json:"rdns,omitempty"`
	RDNSHosting bool         `json:"rdnsHosting,omitempty"`
}

// TimezoneInfo contains the IANA timezone name and UTC offset for an IP.
type TimezoneInfo struct {
	Name   string `json:"name,omitempty"`
	Offset string `json:"offset,omitempty"`
}

// SecurityInfo summarizes anonymity and hosting flags detected for an IP.
type SecurityInfo struct {
	IsTor              bool   `json:"isTor"`
	IsVPN              bool   `json:"isVpn"`
	IsProxy            bool   `json:"isProxy"`
	ProxyType          string `json:"proxyType,omitempty"`
	IsDatacenter       bool   `json:"isDatacenter"`
	IsResidentialProxy bool   `json:"isResidentialProxy"`
}

// PurityInfo captures the calculated purity percentage, tier, and deductions.
type PurityInfo struct {
	PurityPercent int               `json:"purityPercent"`
	RiskPercent   int               `json:"riskPercent"`
	Tier          string            `json:"tier,omitempty"`
	Category      string            `json:"category,omitempty"`
	NativeStatus  string            `json:"nativeStatus,omitempty"`
	IsBroadcast   bool              `json:"isBroadcast"`
	Deductions    []PurityDeduction `json:"deductions,omitempty"`
}

// PurityDeduction represents a single scoring deduction applied to an IP.
type PurityDeduction struct {
	Key   string `json:"key"`
	Delta int    `json:"delta"`
}

// Timings breaks down request latency into network phases in milliseconds.
type Timings struct {
	DNSLookupMs      int64 `json:"dnsLookupMs,omitempty"`
	TCPConnectMs     int64 `json:"tcpConnectMs"`
	ProxyHandshakeMs int64 `json:"proxyHandshakeMs,omitempty"`
	TLSHandshakeMs   int64 `json:"tlsHandshakeMs,omitempty"`
	TTFBMs           int64 `json:"ttfbMs"`
	TotalMs          int64 `json:"totalMs"`
}

// ProxyResult holds the outcome of probing a proxy endpoint, including the
// redacted proxy URL, phase timings, exit IP report, and optional AI checks.
type ProxyResult struct {
	Proxy     string     `json:"proxy"`
	Protocol  string     `json:"protocol"`
	LatencyMs int64      `json:"latencyMs"`
	Timings   Timings    `json:"timings"`
	Report    *Report    `json:"report"`
	AI        []AIResult `json:"ai,omitempty"`
}

// IsResidential reports whether the IP is classified as residential broadband.
func (r *Report) IsResidential() bool {
	if r == nil {
		return false
	}
	cat := strings.ToLower(strings.TrimSpace(r.Purity.Category))
	return cat == "residential" || cat == "isp"
}

// IsDatacenter reports whether the IP is classified as hosting or datacenter.
func (r *Report) IsDatacenter() bool {
	if r == nil {
		return false
	}
	if r.Security.IsDatacenter {
		return true
	}
	cat := strings.ToLower(strings.TrimSpace(r.Purity.Category))
	asnType := strings.ToLower(strings.TrimSpace(r.ASNType))
	return cat == "datacenter" || cat == "hosting" || asnType == "hosting"
}

// IsNative reports whether the IP is marked as native to its declared region.
func (r *Report) IsNative() bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Purity.NativeStatus), "native")
}

// HasRiskFlags reports whether any abuse or anonymity risk flags are present.
func (r *Report) HasRiskFlags() bool {
	if r == nil {
		return false
	}
	return r.IsAbuser || r.Security.IsTor || r.Security.IsVPN || r.Security.IsProxy || r.Security.IsResidentialProxy
}

// ComputeGrade calculates an overall S-D purity grade combining category,
// native status, risk flags, rDNS hosting signals, and purity percentage.
func (r *Report) ComputeGrade() string {
	if r == nil {
		return ""
	}
	if r.IsAbuser || r.Security.IsTor || r.Purity.PurityPercent < 50 {
		return "D"
	}
	if r.IsResidential() && r.IsNative() && !r.HasRiskFlags() && !r.RDNSHosting && r.Purity.PurityPercent >= 90 {
		return "S"
	}
	if r.Purity.PurityPercent >= 80 && !r.IsAbuser {
		return "A"
	}
	if r.Purity.PurityPercent >= 65 {
		return "B"
	}
	return "C"
}
