"""Collect Go sources for repository-wide dependency checks without compiling every package."""

load("@rules_go//go:def.bzl", "go_library")

def architecture_sources():
    """Expose raw sources to the architecture suite through Bazel runfiles."""
    root = not native.package_name()
    children = native.subpackages(
        include = ["api/**", "app/**", "deploy/**", "test/**"] if root else ["**"],
        exclude = ["app/ui/platform/_frontend", "app/ui/platform/_frontend/**"] if root else [],
        allow_empty = True,
    )
    native.filegroup(
        name = "architecture_sources",
        srcs = native.glob(["*.go"], allow_empty = True) + [
            "//" + native.package_name() + ("" if root else "/") + child + ":architecture_sources"
            for child in children
        ],
        visibility = ["//:__subpackages__"],
    )

def matrix_go_library(**kwargs):
    """Gazelle emits one library per Go package. Test-only packages declare sources directly."""
    go_library(**kwargs)
    architecture_sources()
