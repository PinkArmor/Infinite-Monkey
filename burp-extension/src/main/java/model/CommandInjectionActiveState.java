package model;

public record CommandInjectionActiveState(
    CommandInjectionActivePlan plan, CommandInjectionActiveRun run, String error) {}
