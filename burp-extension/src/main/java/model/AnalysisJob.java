package model;

import java.util.UUID;

/** Immutable snapshots shared between worker and EDT. IDs distinguish repeated submissions. */
public record AnalysisJob(
    String id,
    String method,
    String url,
    AnalysisStatus status,
    AnalysisResponse result,
    String errorMessage) {
  public static AnalysisJob queued(String method, String url) {
    return new AnalysisJob(
        UUID.randomUUID().toString(), method, url, AnalysisStatus.QUEUED, null, null);
  }

  public AnalysisJob analyzing() {
    return new AnalysisJob(id, method, url, AnalysisStatus.ANALYZING, null, null);
  }

  public AnalysisJob completed(AnalysisResponse result) {
    return new AnalysisJob(id, method, url, AnalysisStatus.COMPLETED, result, null);
  }

  public AnalysisJob failed(String error) {
    return new AnalysisJob(id, method, url, AnalysisStatus.FAILED, null, error);
  }
}
