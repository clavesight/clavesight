package containerpaths

import "slices"

// Image tells one image from the others. Its layers are not enough: an image that only
// sets a variable has those of the image it was made from.
type Image struct {
	Name   string // "" if it is not known
	Layers []string
}

// Is says whether it is the image with this name and these layers.
func (i Image) Is(name string, layers []string) bool {
	return slices.Equal(i.Layers, layers) && (i.Name == "" || i.Name == name)
}
