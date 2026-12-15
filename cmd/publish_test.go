package cmd

import (
	"testing"

	"github.com/citrs-app/publishr/internal/uploader"
)

func TestPublishResultProjectID(t *testing.T) {
	legacy := &uploader.PublishResult{}
	legacy.Project.ID = "proj_legacy"
	if got := publishResultProjectID(legacy); got != "proj_legacy" {
		t.Fatalf("legacy nested id: got %q", got)
	}

	presigned := &uploader.PublishResult{ProjectID: "proj_presigned"}
	if got := publishResultProjectID(presigned); got != "proj_presigned" {
		t.Fatalf("presigned flat id: got %q", got)
	}

	both := &uploader.PublishResult{ProjectID: "proj_flat"}
	both.Project.ID = "proj_nested"
	if got := publishResultProjectID(both); got != "proj_nested" {
		t.Fatalf("nested wins when both present: got %q", got)
	}

	if got := publishResultProjectID(&uploader.PublishResult{}); got != "" {
		t.Fatalf("empty result must stay empty, got %q", got)
	}
	if got := publishResultProjectID(nil); got != "" {
		t.Fatalf("nil result must stay empty, got %q", got)
	}
}
