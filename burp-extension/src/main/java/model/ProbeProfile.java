package model;

import com.google.gson.annotations.SerializedName;

/** A group of preliminary probes the user can switch on for the selected inputs. */
public record ProbeProfile(
    @SerializedName("profile_id") String profileId,
    String label,
    String purpose,
    @SerializedName("max_requests_per_input") int maxRequestsPerInput,
    @SerializedName("default") boolean enabledByDefault) {}
