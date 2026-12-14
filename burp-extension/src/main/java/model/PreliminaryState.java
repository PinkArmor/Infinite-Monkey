package model;

/**
 * Preliminary-test data of a job: the mapped inputs, the latest run snapshot and the last error.
 * Any part may be null: mapping can fail, and a run exists only once the user starts one.
 */
public record PreliminaryState(InputSurface surface, PreliminaryRun run, String error) {
  public PreliminaryState withRun(PreliminaryRun next) {
    return new PreliminaryState(surface, next, null);
  }

  public PreliminaryState withError(String message) {
    return new PreliminaryState(surface, run, message);
  }
}
