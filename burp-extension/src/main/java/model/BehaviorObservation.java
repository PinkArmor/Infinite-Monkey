package model;

import com.google.gson.annotations.SerializedName;
import java.util.List;

/** Something the endpoint did in response to a variant. An observation is not a finding. */
public record BehaviorObservation(
    @SerializedName("observation_id") String observationId,
    @SerializedName("input_id") String inputId,
    String kind,
    String summary,
    String detail,
    @SerializedName("exchange_numbers") List<Integer> exchangeNumbers,
    @SerializedName("evidence_excerpt") String evidenceExcerpt,
    @SerializedName("possible_families") List<String> possibleFamilies,
    String strength,
    List<String> limitations) {}
