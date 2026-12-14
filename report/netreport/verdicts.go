package netreport

import (
	"github.com/clavesight/clavesight/report/judgement"
	"github.com/clavesight/clavesight/report/policyinfo"
)

// ServerVerdicts is the policy's judgement of a server's report: which
// policy judged it, and one judgement for each protocol report it holds,
// under the same name (TLS judges Server.TLS). The policy makes it and
// never changes the report itself; the writers read both.
type ServerVerdicts struct {
	Policy    *policyinfo.Info  `json:"policy"`
	TLS       *judgement.Report `json:"tls,omitempty"`
	TLSStrict *judgement.Report `json:"tls_strict,omitempty"`
	VNC       *judgement.Report `json:"vnc,omitempty"`
	SSH       *judgement.Report `json:"ssh,omitempty"`
	IKE       *judgement.Report `json:"ike,omitempty"`
	Oracle    *judgement.Report `json:"oracle,omitempty"`
	PPTP      *judgement.Report `json:"pptp,omitempty"`
}

// ClientVerdicts is the policy's judgement of a client's report, as
// ServerVerdicts is of a server's.
type ClientVerdicts struct {
	Policy *policyinfo.Info  `json:"policy"`
	TLS    *judgement.Report `json:"tls,omitempty"`
	SSH    *judgement.Report `json:"ssh,omitempty"`
	IKE    *judgement.Report `json:"ike,omitempty"`
}
