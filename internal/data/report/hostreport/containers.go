package hostreport

// ContainerFolder is a folder holding a container's or image's files.
type ContainerFolder struct {
	Folder string `json:"folder"`
	Is     string `json:"is"` // for example "Docker image alpine:latest"
}

// ImageReadiness is one image's (or container's) own answer, from the
// files found in it. Of the settings inside it only
// openssl.cnf is read, and nothing says what runs in it.
type ImageReadiness struct {
	Name    string   `json:"name"`
	Answers Answers  `json:"answers"` // TLS and SSH
	Parts   []PQPart `json:"parts"`
}
