package model;

public record AuthenticationActiveChange(
    String target,
    String operation,
    String location,
    String before,
    String after,
    String description) {}
