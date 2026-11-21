The `System.Text.Json` namespace provides functionality for serializing to and deserializing from JavaScript Object Notation (JSON). The `System.Text.Json` library is included in the runtime for .NET Core 3.1 and later versions. For other target frameworks, install the [System.Text.Json](https://www.nuget.org/packages/System.Text.Json) NuGet package. The package supports:

- .NET Standard 2.0 and later versions
- .NET Framework 4.6.2 and later versions
- .NET Core 2.0, 2.1, and 2.2

Tip

You can use AI assistance to [migrate from `Newtonsoft.Json`](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#use-ai-for-solution-wide-migration).

`System.Text.Json` focuses primarily on performance, security, and standards compliance. It has some key differences in default behavior and doesn't aim to have feature parity with `Newtonsoft.Json`. For some scenarios, `System.Text.Json` currently has no built-in functionality, but there are recommended workarounds. For other scenarios, workarounds are impractical.

The `System.Text.Json` team is investing in adding the features that are most often requested. If your application depends on a missing feature, consider [filing an issue](https://github.com/dotnet/runtime/issues/new) in the dotnet/runtime GitHub repository to find out if support for your scenario can be added.

Most of this article is about how to use the [JsonSerializer](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializer) API, but it also includes guidance on how to use the [JsonDocument](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsondocument) (which represents the Document Object Model or DOM), [Utf8JsonReader](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.utf8jsonreader), and [Utf8JsonWriter](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.utf8jsonwriter) types.

In Visual Basic, you can't use [Utf8JsonReader](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.utf8jsonreader), which also means you can't write custom converters. Most of the workarounds presented here require that you write custom converters. You can write a custom converter in C# and register it in a Visual Basic project. For more information, see [Visual Basic support](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/visual-basic-support).

[Section titled: Table of differences](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#table-of-differences)

## Table of differences

The following table lists `Newtonsoft.Json` features and `System.Text.Json` equivalents. The equivalents fall into the following categories:

- ✔️ Supported by built-in functionality. Getting similar behavior from `System.Text.Json` might require the use of an attribute or global option.
- ⚠️ Not supported, but workaround is possible. The workarounds are [custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/converters-how-to), which might not provide complete parity with `Newtonsoft.Json` functionality. For some of these, sample code is provided as examples. If you rely on these `Newtonsoft.Json` features, migration will require modifications to your .NET object models or other code changes.
- ❌ Not supported, and workaround is not practical or possible. If you rely on these `Newtonsoft.Json` features, migration will not be possible without significant changes.

Expand table

| Newtonsoft.Json feature | System.Text.Json equivalent |
| --- | --- |
| Case-insensitive deserialization by default | ✔️ [PropertyNameCaseInsensitive global setting](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#case-insensitive-deserialization) |
| Camel-case property names | ✔️ [PropertyNamingPolicy global setting](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/customize-properties#use-a-built-in-naming-policy) |
| Snake-case property names | ✔️ [Snake case naming policy](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#snake-case-naming-policy) |
| Minimal character escaping | ✔️ [Strict character escaping, configurable](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#minimal-character-escaping) |
| `NullValueHandling.Ignore` global setting | ✔️ [DefaultIgnoreCondition global option](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/ignore-properties#ignore-all-null-value-properties) |
| Allow comments | ✔️ [ReadCommentHandling global setting](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#comments) |
| Allow trailing commas | ✔️ [AllowTrailingCommas global setting](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#trailing-commas) |
| Custom converter registration | ✔️ [Order of precedence differs](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#converter-registration-precedence) |
| Default maximum depth 64, configurable | ✔️ [Default maximum depth 64, configurable](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#maximum-depth) |
| `PreserveReferencesHandling` global setting | ✔️ [ReferenceHandling global setting](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#preserve-object-references-and-handle-loops) |
| Serialize or deserialize numbers in quotes | ✔️ [NumberHandling global setting, \[JsonNumberHandling\] attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#allow-or-write-numbers-in-quotes) |
| Deserialize to immutable classes and structs | ✔️ [JsonConstructor, C# 9 Records](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialize-to-immutable-classes-and-structs) |
| Support for fields | ✔️ [IncludeFields global setting, \[JsonInclude\] attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#public-and-non-public-fields) |
| `DefaultValueHandling` global setting | ✔️ [DefaultIgnoreCondition global setting](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#conditionally-ignore-a-property) |
| `NullValueHandling` setting on `[JsonProperty]` | ✔️ [JsonIgnore attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#conditionally-ignore-a-property) |
| `DefaultValueHandling` setting on `[JsonProperty]` | ✔️ [JsonIgnore attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#conditionally-ignore-a-property) |
| Deserialize `Dictionary` with non-string key | ✔️ [Supported](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#dictionary-with-non-string-key) |
| Support for non-public property setters and getters | ✔️ [JsonInclude attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#non-public-property-setters-and-getters) |
| `[JsonConstructor]` attribute | ✔️ [\[JsonConstructor\] attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#specify-constructor-to-use-when-deserializing) |
| `ReferenceLoopHandling` global setting | ✔️ [ReferenceHandling global setting](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#preserve-object-references-and-handle-loops) |
| Callbacks | ✔️ [Callbacks](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#callbacks) |
| NaN, Infinity, -Infinity | ✔️ [Supported](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#nan-infinity--infinity) |
| `Required` setting on `[JsonProperty]` attribute | ✔️ [\[JsonRequired\] attribute and C# required modifier](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#required-properties) |
| `DefaultContractResolver` to ignore properties | ✔️ [DefaultJsonTypeInfoResolver class](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#conditionally-ignore-a-property) |
| Polymorphic serialization | ✔️ [\[JsonDerivedType\] attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#polymorphic-serialization) |
| Polymorphic deserialization | ✔️ [Type discriminator on \[JsonDerivedType\] attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#polymorphic-deserialization) |
| Deserialize string enum value | ✔️ [Deserialize string enum values](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialize-string-enum-values) |
| `MissingMemberHandling` global setting | ✔️ [Handle missing members](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#handle-missing-members) |
| Populate properties without setters | ✔️ [Populate properties without setters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#populate-properties-without-setters) |
| `ObjectCreationHandling` global setting | ✔️ [Reuse rather than replace properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#reuse-rather-than-replace-properties) |
| Support for a broad range of types | ⚠️ [Some types require custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#types-without-built-in-support) |
| Deserialize inferred type to `object` properties | ⚠️ [Not supported, workaround, sample](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialization-of-object-properties) |
| Deserialize JSON `null` literal to non-nullable value types | ⚠️ [Not supported, workaround, sample](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialize-null-to-non-nullable-type) |
| `DateTimeZoneHandling`, `DateFormatString` settings | ⚠️ [Not supported, workaround, sample](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#specify-date-format) |
| `JsonConvert.PopulateObject` method | ⚠️ [Not supported, workaround](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#populate-existing-objects) |
| Support for `System.Runtime.Serialization` attributes | ⚠️ [Not supported, workaround, sample](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#systemruntimeserialization-attributes) |
| `JsonObjectAttribute` | ⚠️ [Not supported, workaround](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#jsonobjectattribute) |
| Allow property names without quotes | ❌ [Not supported by design](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#json-strings-property-names-and-string-values) |
| Allow single quotes around string values | ❌ [Not supported by design](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#json-strings-property-names-and-string-values) |
| Allow non-string JSON values for string properties | ❌ [Not supported by design](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#non-string-values-for-string-properties) |
| `TypeNameHandling.All` global setting | ❌ [Not supported by design](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#typenamehandlingall-not-supported) |
| Support for `JsonPath` queries | ❌ [Not supported](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#json-path-queries-not-supported) |
| Configurable limits | ❌ [Not supported](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#some-limits-not-configurable) |

This is not an exhaustive list of `Newtonsoft.Json` features. The list includes many of the scenarios that have been requested in [GitHub issues](https://github.com/dotnet/runtime/issues?q=is%3Aopen+is%3Aissue+label%3Aarea-System.Text.Json) or [StackOverflow](https://stackoverflow.com/questions/tagged/system.text.json) posts. If you implement a workaround for one of the scenarios listed here that doesn't currently have sample code, and if you want to share your solution, select **This page** in the **Feedback** section at the bottom of this page. That creates an issue in this documentation's GitHub repo and lists it in the **Feedback** section on this page too.

[Section titled: Differences in default behavior](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#differences-in-default-behavior)

## Differences in default behavior

[System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) is strict by default and avoids any guessing or interpretation on the caller's behalf, emphasizing deterministic behavior. The library is intentionally designed this way for performance and security. `Newtonsoft.Json` is flexible by default. This fundamental difference in design is behind many of the following specific differences in default behavior.

[Section titled: Case-insensitive deserialization](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#case-insensitive-deserialization)

### Case-insensitive deserialization

During deserialization, `Newtonsoft.Json` does case-insensitive property name matching by default. The [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) default is case-sensitive, which gives better performance since it's doing an exact match. For information about how to do case-insensitive matching, see [Case-insensitive property matching](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/character-casing).

If you're using `System.Text.Json` indirectly by using ASP.NET Core, you don't need to do anything to get behavior like `Newtonsoft.Json`. ASP.NET Core specifies the settings for camel-casing property names and case-insensitive matching when it uses `System.Text.Json`.

ASP.NET Core also enables deserializing [quoted numbers](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#allow-or-write-numbers-in-quotes) by default.

[Section titled: Minimal character escaping](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#minimal-character-escaping)

### Minimal character escaping

During serialization, `Newtonsoft.Json` is relatively permissive about letting characters through without escaping them. That is, it doesn't replace them with `\uxxxx` where `xxxx` is the character's code point. Where it does escape them, it does so by emitting a `\` before the character (for example, `"` becomes `\"`). [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) escapes more characters by default to provide defense-in-depth protections against cross-site scripting (XSS) or information-disclosure attacks and does so by using the six-character sequence. `System.Text.Json` escapes all non-ASCII characters by default, so you don't need to do anything if you're using `StringEscapeHandling.EscapeNonAscii` in `Newtonsoft.Json`. `System.Text.Json` also escapes HTML-sensitive characters, by default. For information about how to override the default `System.Text.Json` behavior, see [Customize character encoding](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/character-encoding).

[Section titled: Comments](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#comments)

### Comments

During deserialization, `Newtonsoft.Json` ignores comments in the JSON by default. The [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) default is to throw exceptions for comments because the [RFC 8259](https://tools.ietf.org/html/rfc8259) specification doesn't include them. For information about how to allow comments, see [Allow comments and trailing commas](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/invalid-json).

[Section titled: Trailing commas](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#trailing-commas)

### Trailing commas

During deserialization, `Newtonsoft.Json` ignores trailing commas by default. It also ignores multiple trailing commas (for example, `[{"Color":"Red"},{"Color":"Green"},,]`). The [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) default is to throw exceptions for trailing commas because the [RFC 8259](https://tools.ietf.org/html/rfc8259) specification doesn't allow them. For information about how to make `System.Text.Json` accept them, see [Allow comments and trailing commas](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/invalid-json). There's no way to allow multiple trailing commas.

[Section titled: Converter registration precedence](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#converter-registration-precedence)

### Converter registration precedence

The `Newtonsoft.Json` registration precedence for custom converters is as follows:

- Attribute on property
- Attribute on type
- [Converters](https://www.newtonsoft.com/json/help/html/P_Newtonsoft_Json_JsonSerializerSettings_Converters.htm) collection

This order means that a custom converter in the `Converters` collection is overridden by a converter that is registered by applying an attribute at the type level. Both of those registrations are overridden by an attribute at the property level.

The [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) registration precedence for custom converters is different:

- Attribute on property
- [Converters](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.converters#system-text-json-jsonserializeroptions-converters) collection
- Attribute on type

The difference here is that a custom converter in the `Converters` collection overrides an attribute at the type level. The intention behind this order of precedence is to make runtime changes override design-time choices. There's no way to change the precedence.

For more information about custom converter registration, see [Register a custom converter](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/converters-how-to#register-a-custom-converter).

[Section titled: Maximum depth](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#maximum-depth)

### Maximum depth

The latest version of `Newtonsoft.Json` has a maximum depth limit of 64 by default. [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) also has a default limit of 64, and it's configurable by setting [JsonSerializerOptions.MaxDepth](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.maxdepth#system-text-json-jsonserializeroptions-maxdepth).

If you're using `System.Text.Json` indirectly by using ASP.NET Core, the default maximum depth limit is 32. The default value is the same as for model binding and is set in the [JsonOptions class](https://github.com/dotnet/aspnetcore/blob/1f56888ea03f6a113587a6c4ac4d8b2ded326ffa/src/Mvc/Mvc.Core/src/JsonOptions.cs#L17-L20).

[Section titled: JSON strings (property names and string values)](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#json-strings-property-names-and-string-values)

### JSON strings (property names and string values)

During deserialization, `Newtonsoft.Json` accepts property names surrounded by double quotes, single quotes, or without quotes. It accepts string values surrounded by double quotes or single quotes. For example, `Newtonsoft.Json` accepts the following JSON:

JSON

Copy

```json
{
  "name1": "value",
  'name2': "value",
  name3: 'value'
}
```

`System.Text.Json` only accepts property names and string values in double quotes because that format is required by the [RFC 8259](https://tools.ietf.org/html/rfc8259) specification and is the only format considered valid JSON.

A value enclosed in single quotes results in a [JsonException](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonexception) with the following message:

Output

Copy

```output
''' is an invalid start of a value.
```

[Section titled: Non-string values for string properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#non-string-values-for-string-properties)

### Non-string values for string properties

`Newtonsoft.Json` accepts non-string values, such as a number or the literals `true` and `false`, for deserialization to properties of type string. Here's an example of JSON that `Newtonsoft.Json` successfully deserializes to the following class:

JSON

Copy

```json
{
  "String1": 1,
  "String2": true,
  "String3": false
}
```

C#

Copy

```csharp
public class ExampleClass
{
    public string String1 { get; set; }
    public string String2 { get; set; }
    public string String3 { get; set; }
}
```

`System.Text.Json` doesn't deserialize non-string values into string properties. A non-string value received for a string field results in a [JsonException](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonexception) with the following message:

Output

Copy

```output
The JSON value could not be converted to System.String.
```

[Section titled: Scenarios using JsonSerializer](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#scenarios-using-jsonserializer)

## Scenarios using JsonSerializer

Some of the following scenarios aren't supported by built-in functionality, but workarounds are possible. The workarounds are [custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/converters-how-to), which may not provide complete parity with `Newtonsoft.Json` functionality. For some of these, sample code is provided as examples. If you rely on these `Newtonsoft.Json` features, migration will require modifications to your .NET object models or other code changes.

For some of the following scenarios, workarounds are not practical or possible. If you rely on these `Newtonsoft.Json` features, migration will not be possible without significant changes.

[Section titled: Allow or write numbers in quotes](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#allow-or-write-numbers-in-quotes)

### Allow or write numbers in quotes

`Newtonsoft.Json` can serialize or deserialize numbers represented by JSON strings (surrounded by quotes). For example, it can accept: `{"DegreesCelsius":"23"}` instead of `{"DegreesCelsius":23}`. To enable that behavior in [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json), set [JsonSerializerOptions.NumberHandling](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.numberhandling) to [WriteAsString](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonnumberhandling#system-text-json-serialization-jsonnumberhandling-writeasstring) or [AllowReadingFromString](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonnumberhandling#system-text-json-serialization-jsonnumberhandling-allowreadingfromstring), or use the [\[JsonNumberHandling\]](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonnumberhandlingattribute) attribute.

If you're using `System.Text.Json` indirectly by using ASP.NET Core, you don't need to do anything to get behavior like `Newtonsoft.Json`. ASP.NET Core specifies [web defaults](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/configure-options#web-defaults-for-jsonserializeroptions) when it uses `System.Text.Json`, and web defaults allow quoted numbers.

For more information, see [Allow or write numbers in quotes](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/invalid-json).

[Section titled: Specify constructor to use when deserializing](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#specify-constructor-to-use-when-deserializing)

### Specify constructor to use when deserializing

The `Newtonsoft.Json``[JsonConstructor]` attribute lets you specify which constructor to call when deserializing to a POCO.

`System.Text.Json` also has a [\[JsonConstructor\]](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconstructorattribute) attribute. For more information, see [Immutable types and Records](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/immutability).

[Section titled: Conditionally ignore a property](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#conditionally-ignore-a-property)

### Conditionally ignore a property

`Newtonsoft.Json` has several ways to conditionally ignore a property on serialization or deserialization:

- `DefaultContractResolver` lets you select properties to include or ignore, based on arbitrary criteria.
- The `NullValueHandling` and `DefaultValueHandling` settings on `JsonSerializerSettings` let you specify that all null-value or default-value properties should be ignored.
- The `NullValueHandling` and `DefaultValueHandling` settings on the `[JsonProperty]` attribute let you specify individual properties that should be ignored when set to null or the default value.

[System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) provides the following ways to ignore properties or fields while serializing:

- The [\[JsonIgnore\]](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/ignore-properties#ignore-individual-properties) attribute on a property causes the property to be omitted from the JSON during serialization.
- The [IgnoreReadOnlyProperties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/ignore-properties#ignore-all-read-only-properties) global option lets you ignore all read-only properties.
- If you're [including fields](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/fields), the [JsonSerializerOptions.IgnoreReadOnlyFields](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.ignorereadonlyfields) global option lets you ignore all read-only fields.
- The `DefaultIgnoreCondition` global option lets you [ignore all value type properties that have default values](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/ignore-properties#ignore-all-default-value-properties), or [ignore all reference type properties that have null values](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/ignore-properties#ignore-all-null-value-properties).

In addition, in .NET 7 and later versions, you can customize the JSON contract to ignore properties based on arbitrary criteria. For more information, see [Custom contracts](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/custom-contracts).

[Section titled: Public and non-public fields](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#public-and-non-public-fields)

### Public and non-public fields

`Newtonsoft.Json` can serialize and deserialize fields as well as properties.

In [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json), use the [JsonSerializerOptions.IncludeFields](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.includefields#system-text-json-jsonserializeroptions-includefields) global setting or the [\[JsonInclude\]](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonincludeattribute) attribute to include public fields when serializing or deserializing. For an example, see [Include fields](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/fields).

[Section titled: Preserve object references and handle loops](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#preserve-object-references-and-handle-loops)

### Preserve object references and handle loops

By default, `Newtonsoft.Json` serializes by value. For example, if an object contains two properties that contain a reference to the same `Person` object, the values of that `Person` object's properties are duplicated in the JSON.

`Newtonsoft.Json` has a `PreserveReferencesHandling` setting on `JsonSerializerSettings` that lets you serialize by reference:

- An identifier metadata is added to the JSON created for the first `Person` object.
- The JSON that is created for the second `Person` object contains a reference to that identifier instead of property values.

`Newtonsoft.Json` also has a `ReferenceLoopHandling` setting that lets you ignore circular references rather than throw an exception.

To preserve references and handle circular references in [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json), set [JsonSerializerOptions.ReferenceHandler](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.referencehandler) to [Preserve](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.referencehandler.preserve). The `ReferenceHandler.Preserve` setting is equivalent to `PreserveReferencesHandling` = `PreserveReferencesHandling.All` in `Newtonsoft.Json`.

The `ReferenceHandler.IgnoreCycles` option has behavior similar to Newtonsoft.Json `ReferenceLoopHandling.Ignore`. One difference is that the System.Text.Json implementation replaces reference loops with the `null` JSON token instead of ignoring the object reference. For more information, see [Ignore circular references](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/preserve-references#ignore-circular-references).

Like the Newtonsoft.Json [ReferenceResolver](https://www.newtonsoft.com/json/help/html/P_Newtonsoft_Json_JsonSerializer_ReferenceResolver.htm), the [System.Text.Json.Serialization.ReferenceResolver](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.referenceresolver) class defines the behavior of preserving references on serialization and deserialization. Create a derived class to specify custom behavior. For an example, see [GuidReferenceResolver](https://github.com/dotnet/docs/blob/main/docs/standard/serialization/system-text-json/snippets/how-to-contd/csharp/GuidReferenceResolverExample.cs).

Some related `Newtonsoft.Json` features aren't supported:

- [JsonPropertyAttribute.IsReference](https://www.newtonsoft.com/json/help/html/P_Newtonsoft_Json_JsonPropertyAttribute_IsReference.htm)
- [JsonPropertyAttribute.ReferenceLoopHandling](https://www.newtonsoft.com/json/help/html/P_Newtonsoft_Json_JsonPropertyAttribute_ReferenceLoopHandling.htm)

For more information, see [Preserve references and handle circular references](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/preserve-references).

[Section titled: Dictionary with non-string key](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#dictionary-with-non-string-key)

### Dictionary with non-string key

Both `Newtonsoft.Json` and `System.Text.Json` support collections of type `Dictionary<TKey, TValue>`. For information about supported key types, see [Supported key types](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/supported-types#supported-key-types).

Caution

Deserializing to a `Dictionary<TKey, TValue>` where `TKey` is typed as anything other than `string` could introduce a security vulnerability in the consuming application. For more information, see [dotnet/runtime#4761](https://github.com/dotnet/runtime/issues/4761).

[Section titled: Types without built-in support](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#types-without-built-in-support)

### Types without built-in support

[System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) doesn't provide built-in support for the following types:

- [DataTable](https://learn.microsoft.com/en-us/dotnet/api/system.data.datatable) and related types (for more information, see [Supported types](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/supported-types#systemdata-namespace))
- [ExpandoObject](https://learn.microsoft.com/en-us/dotnet/api/system.dynamic.expandoobject)
- [TimeZoneInfo](https://learn.microsoft.com/en-us/dotnet/api/system.timezoneinfo)
- [BigInteger](https://learn.microsoft.com/en-us/dotnet/api/system.numerics.biginteger)
- [DBNull](https://learn.microsoft.com/en-us/dotnet/api/system.dbnull)
- [Type](https://learn.microsoft.com/en-us/dotnet/api/system.type)
- [ValueTuple](https://learn.microsoft.com/en-us/dotnet/api/system.valuetuple) and its associated generic types

Custom converters can be implemented for types that don't have built-in support.

[Section titled: Polymorphic serialization](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#polymorphic-serialization)

### Polymorphic serialization

`Newtonsoft.Json` automatically does polymorphic serialization. Starting in .NET 7, [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) supports polymorphic serialization through the [JsonDerivedTypeAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonderivedtypeattribute) attribute. For more information, see [Serialize properties of derived classes](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/polymorphism).

[Section titled: Polymorphic deserialization](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#polymorphic-deserialization)

### Polymorphic deserialization

`Newtonsoft.Json` has a `TypeNameHandling` setting that adds type-name metadata to the JSON while serializing. It uses the metadata while deserializing to do polymorphic deserialization. Starting in .NET 7, [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) relies on type discriminator information to perform polymorphic deserialization. This metadata is emitted in the JSON and then used during deserialization to determine whether to deserialize to the base type or a derived type. For more information, see [Serialize properties of derived classes](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/polymorphism).

To support polymorphic deserialization in older .NET versions, create a converter like the example in [How to write custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/converters-how-to#support-polymorphic-deserialization).

[Section titled: Deserialize string enum values](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialize-string-enum-values)

### Deserialize string enum values

By default, System.Text.Json doesn't support deserializing string enum values, whereas `Newtonsoft.Json` does. For example, the following code throws a [JsonException](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonexception):

C#

Copy

```csharp
string json = "{ \"Text\": \"Hello\", \"Enum\": \"Two\" }";
var _ = JsonSerializer.Deserialize<MyObj>(json); // Throws exception.

class MyObj
{
    public string Text { get; set; } = "";
    public MyEnum Enum { get; set; }
}

enum MyEnum
{
    One,
    Two,
    Three
}
```

However, you can enable deserialization of string enum values by using the [JsonStringEnumConverter](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonstringenumconverter) converter. For more information, see [Enums as strings](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/customize-properties#enums-as-strings).

[Section titled: Deserialization of object properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialization-of-object-properties)

### Deserialization of object properties

When `Newtonsoft.Json` deserializes to [Object](https://learn.microsoft.com/en-us/dotnet/api/system.object), it:

- Infers the type of primitive values in the JSON payload (other than `null`) and returns the stored `string`, `long`, `double`, `boolean`, or `DateTime` as a boxed object. _Primitive values_ are single JSON values such as a JSON number, string, `true`, `false`, or `null`.
- Returns a `JObject` or `JArray` for complex values in the JSON payload. _Complex values_ are collections of JSON key-value pairs within braces (`{}`) or lists of values within brackets (`[]`). The properties and values within the braces or brackets can have additional properties or values.
- Returns a null reference when the payload has the `null` JSON literal.

[System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) stores a boxed `JsonElement` for both primitive and complex values whenever deserializing to [Object](https://learn.microsoft.com/en-us/dotnet/api/system.object), for example:

- An `object` property.
- An `object` dictionary value.
- An `object` array value.
- A root `object`.

However, `System.Text.Json` treats `null` the same as `Newtonsoft.Json` and returns a null reference when the payload has the `null` JSON literal in it.

To implement type inference for `object` properties, create a converter like the example in [How to write custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/converters-how-to#deserialize-inferred-types-to-object-properties).

[Section titled: Deserialize null to non-nullable type](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialize-null-to-non-nullable-type)

### Deserialize null to non-nullable type

`Newtonsoft.Json` doesn't throw an exception in the following scenario:

- `NullValueHandling` is set to `Ignore`, and
- During deserialization, the JSON contains a null value for a non-nullable value type.

In the same scenario, [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) does throw an exception. (The corresponding null-handling setting in `System.Text.Json` is [JsonSerializerOptions.IgnoreNullValues](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.ignorenullvalues#system-text-json-jsonserializeroptions-ignorenullvalues) = `true`.)

If you own the target type, the best workaround is to make the property in question nullable (for example, change `int` to `int?`).

Another workaround is to make a converter for the type, such as the following example that handles null values for `DateTimeOffset` types:

C#

Copy

```csharp
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SystemTextJsonSamples
{
    public class DateTimeOffsetNullHandlingConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(
            ref Utf8JsonReader reader,
            Type typeToConvert,
            JsonSerializerOptions options) =>
            reader.TokenType == JsonTokenType.Null
                ? default
                : reader.GetDateTimeOffset();

        public override void Write(
            Utf8JsonWriter writer,
            DateTimeOffset dateTimeValue,
            JsonSerializerOptions options) =>
            writer.WriteStringValue(dateTimeValue);
    }
}
```

Register this custom converter by [using an attribute on the property](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/converters-how-to#registration-sample---jsonconverter-on-a-property) or by [adding the converter](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/converters-how-to#registration-sample---converters-collection) to the [Converters](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.converters#system-text-json-jsonserializeroptions-converters) collection.

**Note:** The preceding converter **handles null values differently** than `Newtonsoft.Json` does for POCOs that specify default values. For example, suppose the following code represents your target object:

C#

Copy

```csharp
public class WeatherForecastWithDefault
{
    public WeatherForecastWithDefault()
    {
        Date = DateTimeOffset.Parse("2001-01-01");
        Summary = "No summary";
    }
    public DateTimeOffset Date { get; set; }
    public int TemperatureCelsius { get; set; }
    public string Summary { get; set; }
}
```

And suppose the following JSON is deserialized by using the preceding converter:

JSON

Copy

```json
{
  "Date": null,
  "TemperatureCelsius": 25,
  "Summary": null
}
```

After deserialization, the `Date` property has 1/1/0001 (`default(DateTimeOffset)`), that is, the value set in the constructor is overwritten. Given the same POCO and JSON, `Newtonsoft.Json` deserialization would leave 1/1/2001 in the `Date` property.

[Section titled: Deserialize to immutable classes and structs](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#deserialize-to-immutable-classes-and-structs)

### Deserialize to immutable classes and structs

`Newtonsoft.Json` can deserialize to immutable classes and structs because it can use constructors that have parameters.

In [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json), use the [\[JsonConstructor\]](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconstructorattribute) attribute to specify use of a parameterized constructor. Records in C# 9 are also immutable and are supported as deserialization targets. For more information, see [Immutable types and Records](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/immutability).

[Section titled: Required properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#required-properties)

### Required properties

In `Newtonsoft.Json`, you specify that a property is required by setting `Required` on the `[JsonProperty]` attribute. `Newtonsoft.Json` throws an exception if no value is received in the JSON for a property marked as required.

Starting in .NET 7, you can use the C# `required` modifier or the [JsonRequiredAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonrequiredattribute) attribute on a required property. System.Text.Json throws an exception if the JSON payload doesn't contain a value for the marked property. For more information, see [Required properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/required-properties).

[Section titled: Specify date format](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#specify-date-format)

### Specify date format

`Newtonsoft.Json` provides several ways to control how properties of `DateTime` and `DateTimeOffset` types are serialized and deserialized:

- The `DateTimeZoneHandling` setting can be used to serialize all `DateTime` values as UTC dates.
- The `DateFormatString` setting and `DateTime` converters can be used to customize the format of date strings.

[System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) supports ISO 8601-1:2019, including the RFC 3339 profile. This format is widely adopted, unambiguous, and makes round trips precisely. To use any other format, create a custom converter. For example, the following converters serialize and deserialize JSON that uses Unix epoch format with or without a time zone offset (values such as `/Date(1590863400000-0700)/` or `/Date(1590863400000)/`):

C#

Copy

```csharp
sealed class UnixEpochDateTimeOffsetConverter : System.Text.Json.Serialization.JsonConverter<DateTimeOffset>
{
    static readonly DateTimeOffset s_epoch = new(1970, 1, 1, 0, 0, 0, TimeSpan.Zero);
    static readonly Regex s_regex = new(
        "^/Date\\(([+-]*\\d+)([+-])(\\d{2})(\\d{2})\\)/$",
        RegexOptions.CultureInvariant);

    public override DateTimeOffset Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options)
    {
        string formatted = reader.GetString()!;
        Match match = s_regex.Match(formatted);

        if (
                !match.Success
                || !long.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long unixTime)
                || !int.TryParse(match.Groups[3].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int hours)
                || !int.TryParse(match.Groups[4].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int minutes))
        {
            throw new System.Text.Json.JsonException();
        }

        int sign = match.Groups[2].Value[0] == '+' ? 1 : -1;
        TimeSpan utcOffset = new(hours * sign, minutes * sign, 0);

        return s_epoch.AddMilliseconds(unixTime).ToOffset(utcOffset);
    }

    public override void Write(
        Utf8JsonWriter writer,
        DateTimeOffset value,
        JsonSerializerOptions options)
    {
        long unixTime = value.ToUnixTimeMilliseconds();

        TimeSpan utcOffset = value.Offset;

        string formatted = string.Create(
            CultureInfo.InvariantCulture,
            $"/Date({unixTime}{(utcOffset >= TimeSpan.Zero ? "+" : "-")}{utcOffset:hhmm})/");

        writer.WriteStringValue(formatted);
    }
}
```

C#

Copy

```csharp
sealed class UnixEpochDateTimeConverter : System.Text.Json.Serialization.JsonConverter<DateTime>
{
    static readonly DateTime s_epoch = new(1970, 1, 1, 0, 0, 0);
    static readonly Regex s_regex = new(
        "^/Date\\(([+-]*\\d+)\\)/$",
        RegexOptions.CultureInvariant);

    public override DateTime Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options)
    {
        string formatted = reader.GetString()!;
        Match match = s_regex.Match(formatted);

        if (
            !match.Success
            || !long.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long unixTime))
        {
            throw new System.Text.Json.JsonException();
        }

        return s_epoch.AddMilliseconds(unixTime);
    }

    public override void Write(
        Utf8JsonWriter writer,
        DateTime value,
        JsonSerializerOptions options)
    {
        long unixTime = (value - s_epoch).Ticks / TimeSpan.TicksPerMillisecond;

        string formatted = string.Create(CultureInfo.InvariantCulture, $"/Date({unixTime})/");
        writer.WriteStringValue(formatted);
    }
}
```

For more information, see [DateTime and DateTimeOffset support in System.Text.Json](https://learn.microsoft.com/en-us/dotnet/standard/datetime/system-text-json-support).

[Section titled: Callbacks](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#callbacks)

### Callbacks

`Newtonsoft.Json` lets you execute custom code at several points in the serialization or deserialization process:

- OnDeserializing (when beginning to deserialize an object)
- OnDeserialized (when finished deserializing an object)
- OnSerializing (when beginning to serialize an object)
- OnSerialized (when finished serializing an object)

System.Text.Json exposes the same notifications during serialization and deserialization. To use them, implement one or more of the following interfaces from the [System.Text.Json.Serialization](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization) namespace:

- [IJsonOnDeserializing](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.ijsonondeserializing)
- [IJsonOnDeserialized](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.ijsonondeserialized)
- [IJsonOnSerializing](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.ijsononserializing)
- [IJsonOnSerialized](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.ijsononserialized)

Here's an example that checks for a null property and writes messages at start and end of serialization and deserialization:

C#

Copy

```csharp
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Callbacks
{
    public class WeatherForecast :
        IJsonOnDeserializing, IJsonOnDeserialized,
        IJsonOnSerializing, IJsonOnSerialized
    {
        public DateTime Date { get; set; }
        public int TemperatureCelsius { get; set; }
        public string? Summary { get; set; }

        void IJsonOnDeserializing.OnDeserializing() => Console.WriteLine("\nBegin deserializing");
        void IJsonOnDeserialized.OnDeserialized()
        {
            Validate();
            Console.WriteLine("Finished deserializing");
        }
        void IJsonOnSerializing.OnSerializing()
        {
            Console.WriteLine("Begin serializing");
            Validate();
        }
        void IJsonOnSerialized.OnSerialized() => Console.WriteLine("Finished serializing");

        private void Validate()
        {
            if (Summary is null)
            {
                Console.WriteLine("The 'Summary' property is 'null'.");
            }
        }
    }

    public class Program
    {
        public static void Main()
        {
            var weatherForecast = new WeatherForecast
            {
                Date = DateTime.Parse("2019-08-01"),
                TemperatureCelsius = 25,
            };

            string jsonString = JsonSerializer.Serialize(weatherForecast);
            Console.WriteLine(jsonString);

            weatherForecast = JsonSerializer.Deserialize<WeatherForecast>(jsonString);
            Console.WriteLine($"Date={weatherForecast?.Date}");
            Console.WriteLine($"TemperatureCelsius={weatherForecast?.TemperatureCelsius}");
            Console.WriteLine($"Summary={weatherForecast?.Summary}");
        }
    }
}
// output:
//Begin serializing
//The 'Summary' property is 'null'.
//Finished serializing
//{"Date":"2019-08-01T00:00:00","TemperatureCelsius":25,"Summary":null}

//Begin deserializing
//The 'Summary' property is 'null'.
//Finished deserializing
//Date=8/1/2019 12:00:00 AM
//TemperatureCelsius = 25
//Summary=
```

The `OnDeserializing` code doesn't have access to the new POCO instance. To manipulate the new POCO instance at the start of deserialization, put that code in the POCO constructor.

[Section titled: Non-public property setters and getters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#non-public-property-setters-and-getters)

### Non-public property setters and getters

`Newtonsoft.Json` can use private and internal property setters and getters via the `JsonProperty` attribute.

[System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) supports private and internal property setters and getters via the [\[JsonInclude\]](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonincludeattribute) attribute. For sample code, see [Non-public property accessors](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/immutability#non-public-members-and-property-accessors).

[Section titled: Populate existing objects](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#populate-existing-objects)

### Populate existing objects

The `JsonConvert.PopulateObject` method in `Newtonsoft.Json` deserializes a JSON document to an existing instance of a class, instead of creating a new instance. [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) always creates a new instance of the target type by using the default public parameterless constructor. Custom converters can deserialize to an existing instance.

[Section titled: Reuse rather than replace properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#reuse-rather-than-replace-properties)

### Reuse rather than replace properties

Starting in .NET 8, System.Text.Json supports reusing initialized properties rather than replacing them. There are some differences in behavior, which you can read about in the [API proposal](https://github.com/dotnet/runtime/issues/78556).

For more information, see [Populate initialized properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/populate-properties).

[Section titled: Populate properties without setters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#populate-properties-without-setters)

### Populate properties without setters

Starting in .NET 8, System.Text.Json supports populating properties, including those that don't have a setter. For more information, see [Populate initialized properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/populate-properties).

[Section titled: Snake case naming policy](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#snake-case-naming-policy)

### Snake case naming policy

System.Text.Json includes a built-in naming policy for snake case. However, there are some behavior differences with `Newtonsoft.Json` for some inputs. The following table shows some of these differences when converting input using the [JsonNamingPolicy.SnakeCaseLower](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonnamingpolicy.snakecaselower#system-text-json-jsonnamingpolicy-snakecaselower) policy.

Expand table

| Input | Newtonsoft.Json result | System.Text.Json result |
| --- | --- | --- |
| "AB1" | "a\_b1" | "ab1" |
| "SHA512Managed" | "sh\_a512\_managed" | "sha512\_managed" |
| "abc123DEF456" | "abc123\_de\_f456" | "abc123\_def456" |
| "KEBAB-CASE" | "keba\_b-\_case" | "kebab-case" |

[Section titled: System.Runtime.Serialization attributes](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#systemruntimeserialization-attributes)

### System.Runtime.Serialization attributes

[System.Runtime.Serialization](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.serialization) attributes such as [DataContractAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.serialization.datacontractattribute), [DataMemberAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.serialization.datamemberattribute), and [IgnoreDataMemberAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.serialization.ignoredatamemberattribute) let you define a _data contract_. A data contract is a formal agreement between a service and a client that abstractly describes the data to be exchanged. The data contract precisely defines which properties are serialized for exchange.

System.Text.Json doesn't have built-in support for these attributes. However, starting in .NET 7, you can use a [custom type resolver](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/custom-contracts) to add support. For a sample, see [ZCS.DataContractResolver](https://github.com/zcsizmadia/ZCS.DataContractResolver).

[Section titled: Octal numbers](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#octal-numbers)

### Octal numbers

`Newtonsoft.Json` treats numbers with a leading zero as octal numbers. [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) doesn't allow leading zeroes because the [RFC 8259](https://tools.ietf.org/html/rfc8259) specification doesn't allow them.

[Section titled: Handle missing members](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#handle-missing-members)

### Handle missing members

If the JSON that's being deserialized includes properties that are missing in the target type, `Newtonsoft.Json` can be configured to throw exceptions. By default, [System.Text.Json](https://learn.microsoft.com/en-us/dotnet/api/system.text.json) ignores extra properties in the JSON, except when you use the [\[JsonExtensionData\] attribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/handle-overflow).

In .NET 8 and later versions, you can set your preference for whether to skip or disallow unmapped JSON properties using one of the following means:

- Apply the [JsonUnmappedMemberHandlingAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonunmappedmemberhandlingattribute) attribute to the type you're deserializing to.
- To set your preference globally, set the [JsonSerializerOptions.UnmappedMemberHandling](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions.unmappedmemberhandling#system-text-json-jsonserializeroptions-unmappedmemberhandling) property. Or, for source generation, set the [JsonSourceGenerationOptionsAttribute.UnmappedMemberHandling](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonsourcegenerationoptionsattribute.unmappedmemberhandling#system-text-json-serialization-jsonsourcegenerationoptionsattribute-unmappedmemberhandling) property and apply the attribute to your [JsonSerializerContext](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonserializercontext) class.
- Customize the [JsonTypeInfo.UnmappedMemberHandling](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.metadata.jsontypeinfo.unmappedmemberhandling#system-text-json-serialization-metadata-jsontypeinfo-unmappedmemberhandling) property.

[Section titled: JsonObjectAttribute](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/migrate-from-newtonsoft?pivots=dotnet-10-0#jsonobjectattribute)

### JsonObjectAttribute

`Newtonsoft.Json` has an attribute, `JsonObjectAttribute`, that can be applied at the _type level_ to control which members are serialized, how `null` values are handled, and whether all members are required. System.Text.Json has no equivalent attribute that can be applied on a type. For some behaviors, such as `null` value handling, you can configure the same behavior either on the global [JsonSerializerOptions](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializeroptions) or individually on each property using [JsonIgnoreAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonignoreattribute).

Consider the following example that uses `Newtonsoft.Json.JsonObjectAttribute` to specify that all `null` properties should be ignored:

C#

Copy

```csharp
[JsonObject(ItemNullValueHandling = NullValueHandling.Ignore)]
public class Person { ... }
```

In System.Text.Json, you can set the behavior [for all types and properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/ignore-properties#ignore-all-null-value-properties):

C#

Copy

```csharp
JsonSerializerOptions options = new()
{
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
};

string json = JsonSerializer.Serialize<Person>(person, options);
```

Or you can set the behavior [on each property separately](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/ignore-properties#ignore-individual-properties):

C#

Copy

```csharp
public class Person
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Age { get; set; }
}
```

Next, consider the following example that uses `Newtonsoft.Json.JsonObjectAttribute` to specify that all member properties must be present in the JSON:

C#

Copy

```csharp
[JsonObject(ItemRequired = Required.Always)]
public class Person { ... }
```

You can achieve the same behavior in System.Text.Json by adding the C# `required` modifier or the [JsonRequiredAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonrequiredattribute) _to each property_. For more information, see [Required properties](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json/required-properties).

C#

Copy

```csharp
public class Person
{
    [JsonRequired]
    public string? Name { get; set; }

    public required int? Age { get; set; }
}
```

Finally, consider the following example that uses `Newtonsoft.Json.JsonObjectAttribute` to specify a title for JSON schema generation:

C#

Copy

```csharp
[JsonObject(Title = "PersonTitle")]
public class Person { ... }
```
