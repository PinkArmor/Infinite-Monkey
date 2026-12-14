package model;

import java.util.List;

/** What the user picked on the Preliminary Test tab before pressing Run. */
public record PreliminarySelection(
    List<String> inputIds,
    List<String> profiles,
    List<String> customPayloads,
    String customMode,
    int requestBudget) {}
