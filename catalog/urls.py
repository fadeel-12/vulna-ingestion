"""URL routing for catalog endpoints under /api/v1/."""

from django.urls import path
from .views import (
    HealthCheckView,
    SyncStatusView,
    SyncTriggerView,
    VulnerabilityDetailView,
    VulnerabilityListView,
)

urlpatterns = [
    path("health", HealthCheckView.as_view(), name="health-check"),
    path("admin/sync/trigger", SyncTriggerView.as_view(), name="sync-trigger"),
    path("admin/sync/status", SyncStatusView.as_view(), name="sync-status"),
    path("vulnerabilities", VulnerabilityListView.as_view(), name="vulnerability-list"),
    path("vulnerabilities/<str:cve_id>", VulnerabilityDetailView.as_view(), name="vulnerability-detail"),
]
