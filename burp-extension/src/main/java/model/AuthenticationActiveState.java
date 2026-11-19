package model;

public record AuthenticationActiveState(
    AuthenticationActivePlan plan,
    AuthenticationActiveRun run,
    AuthenticationActiveConfirm confirmation,
    String error) {}
