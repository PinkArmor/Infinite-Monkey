package model;

import java.util.List;

public record SequenceAnalysisRequest(String family, List<SequenceItem> items) {}
