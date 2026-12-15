package hostreport

// StoreLeftOut counts the store certificates left out for one reason.
type StoreLeftOut struct {
	Reason       string `json:"reason"`
	Certificates int    `json:"certificates"`
}
