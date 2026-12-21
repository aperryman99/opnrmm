// Package version holds the build version, set with -ldflags.
package version

// Version is overridden at build time: -ldflags "-X github.com/aperryman99/opnrmm/internal/version.Version=v0.1.0"
var Version = "0.1.0-dev"
