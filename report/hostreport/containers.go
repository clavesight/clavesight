package hostreport

// ContainerFolder is a folder holding a container's or image's files.
type ContainerFolder struct {
	Folder string `json:"folder"`
	Is     string `json:"is"` // for example "Docker image alpine:latest"
}

// ImageReadiness is one image's (or container's) own answer, from the
// files found in it. Settings inside it are not read, and nothing says
// what runs in it.
type ImageReadiness struct {
	Name  string   `json:"name"`
	TLS   string   `json:"tls"`
	SSH   string   `json:"ssh"`
	Parts []PQPart `json:"parts"`
}
