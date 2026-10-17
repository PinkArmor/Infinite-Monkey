package model;

import com.google.gson.annotations.SerializedName;

public record FamilyCapability(
    String domain, String family, @SerializedName("support_status") String supportStatus) {}
