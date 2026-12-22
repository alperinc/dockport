package lanscan

import "os"

func selfName() string { n, _ := os.Hostname(); return n }
