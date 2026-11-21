package model;

public record AuthorizationActiveState(
    AuthorizationActivePlan plan,
    AuthorizationActiveRun run,
    AuthorizationActiveConfirm confirmation,
    String error) {}
