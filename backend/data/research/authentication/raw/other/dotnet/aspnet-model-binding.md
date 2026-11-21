# Model Binding in ASP.NET Core

Feedback

Summarize this article for me


Note

This isn't the latest version of this article. For the current release, see the [.NET 10 version of this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0&preserve-view=true).

Warning

This version of ASP.NET Core is no longer supported. For more information, see the [.NET and .NET Core Support Policy](https://dotnet.microsoft.com/platform/support/policy/dotnet-core). For the current release, see the [.NET 10 version of this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0&preserve-view=true).

This article explains what model binding is, how it works, and how to customize its behavior.

[Section titled: What is Model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#what-is-model-binding)

## What is Model binding

Controllers and Razor pages work with data that comes from HTTP requests. For example, route data may provide a record key, and posted form fields may provide values for the properties of the model. Writing code to retrieve each of these values and convert them from strings to .NET types would be tedious and error-prone. Model binding automates this process. The model binding system:

- Retrieves data from various sources such as route data, form fields, and query strings.
- Provides the data to controllers and Razor pages in method parameters and `public` properties.
- Converts string data to .NET types.
- Updates properties of complex types.

[Section titled: Example](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#example)

## Example

Suppose you have the following action method:

C#

Copy

```csharp
[HttpGet("{id}")]
public ActionResult<Pet> GetById(int id, bool dogsOnly)
```

And the app receives a request with this URL:

HTTP

Copy

```http
https://contoso.com/api/pets/2?DogsOnly=true
```

Model binding goes through the following steps after the routing system selects the action method:

- Finds the first parameter of `GetById`, an integer named `id`.
- Looks through the available sources in the HTTP request and finds `id` = "2" in route data.
- Converts the string "2" into integer 2.
- Finds the next parameter of `GetById`, a boolean named `dogsOnly`.
- Looks through the sources and finds "DogsOnly=true" in the query string. Name matching is not case-sensitive.
- Converts the string "true" into boolean `true`.

The framework then calls the `GetById` method, passing in 2 for the `id` parameter, and `true` for the `dogsOnly` parameter.

In the preceding example, the model binding targets are method parameters that are [simple](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) types. Targets may also be the properties of a complex type. After each property is successfully bound, [model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0) occurs for that property. The record of what data is bound to the model, and any binding or validation errors, is stored in [ControllerBase.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate) or [PageModel.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate). To find out if this process was successful, the app checks the [ModelState.IsValid](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelstatedictionary.isvalid#microsoft-aspnetcore-mvc-modelbinding-modelstatedictionary-isvalid) flag.

[Section titled: Targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#targets)

## Targets

Model binding tries to find values for the following kinds of targets:

- Parameters of the controller action method that a request is routed to.
- Parameters of the Razor Pages handler method that a request is routed to.
- Public (`public`) properties of a controller or `PageModel` class, if specified by attributes.

[Section titled: [BindProperty] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperty-attribute)

### \[BindProperty\] attribute

Can be applied to a `public` property of a controller or `PageModel` class to cause model binding to target that property:

C#

Copy

```csharp
public class EditModel : PageModel
{
    [BindProperty]
    public Instructor? Instructor { get; set; }

    // ...
}
```

[Section titled: [BindProperties] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperties-attribute)

### \[BindProperties\] attribute

Can be applied to a controller or `PageModel` class to tell model binding to target all `public` properties of the class:

C#

Copy

```csharp
[BindProperties]
public class CreateModel : PageModel
{
    public Instructor? Instructor { get; set; }

    // ...
}
```

[Section titled: Model binding for HTTP GET requests](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#model-binding-for-http-get-requests)

### Model binding for HTTP GET requests

By default, properties are not bound for HTTP GET requests. Typically, all you need for a GET request is a record ID parameter. The record ID is used to look up the item in the database. Therefore, there is no need to bind a property that holds an instance of the model. In scenarios where you do want properties bound to data from GET requests, set the `SupportsGet` property to `true`:

C#

Copy

```csharp
[BindProperty(Name = "ai_user", SupportsGet = true)]
public string? ApplicationInsightsCookie { get; set; }
```

[Section titled: Model binding simple and complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#model-binding-simple-and-complex-types)

## Model binding simple and complex types

Model binding uses specific definitions for the types it operates on. A _simple type_ is converted from a single string using [TypeConverter](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.typeconverter) or a `TryParse` method. A _complex type_ is converted from multiple input values. The framework determines the difference based on the existence of a `TypeConverter` or `TryParse`. We recommend creating a type converter or using `TryParse` for a `string` to `SomeType` conversion that doesn't require external resources or multiple inputs.

[Section titled: Sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#sources)

## Sources

By default, model binding gets data in the form of key-value pairs from the following sources in an HTTP request:

1. Form fields
2. The request body (For [controllers that have the \[ApiController\] attribute](https://learn.microsoft.com/en-us/aspnet/core/web-api/?view=aspnetcore-10.0#binding-source-parameter-inference).)
3. Route data
4. Query string parameters
5. Uploaded files

For each target parameter or property, the sources are scanned in the order indicated in the preceding list. There are a few exceptions:

- Route data and query string values are used only for [simple](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) types.
- Uploaded files are bound only to target types that implement `IFormFile` or `IEnumerable<IFormFile>`.

Note

For form fields, model binding matches form data keys against model properties or action parameters. In HTML forms, input data is submitted using the `name` attribute of each form control; an element with only an `id` attribute is not included in the HTTP form submission. When using [Tag Helpers](https://learn.microsoft.com/en-us/aspnet/core/mvc/views/tag-helpers/intro?view=aspnetcore-10.0) for form model binding, the rendered HTML element includes `name` and `id` attributes automatically. Their values can differ for nested properties; only `name` determines the submitted form data key.

If the default source is not correct, use one of the following attributes to specify the source:

- [`[FromQuery]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromqueryattribute) \- Gets values from the query string.
- [`[FromRoute]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromrouteattribute) \- Gets values from route data.
- [`[FromForm]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromformattribute) \- Gets values from posted form fields.
- [`[FromBody]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.frombodyattribute) \- Gets values from the request body.
- [`[FromHeader]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromheaderattribute) \- Gets values from HTTP headers.

Note

[C# union types](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/builtin-types/union) are supported only with `[FromBody]`. The other binding sources—`[FromQuery]`, `[FromRoute]`, `[FromForm]`, and `[FromHeader]`—bind string values without JSON parsing, so they can't dispatch to a union case.

These attributes:

- Are added to model properties individually and not to the model class, as in the following example:

C#

Copy




```csharp
public class Instructor
{
      public int Id { get; set; }

      [FromQuery(Name = "Note")]
      public string? NoteFromQueryString { get; set; }

      // ...
}
```

- Optionally accept a model name value in the constructor. This option is provided in case the property name doesn't match the value in the request. For instance, the value in the request might be a header with a hyphen in its name, as in the following example:

C#

Copy




```csharp
public void OnGet([FromHeader(Name = "Accept-Language")] string language)
```


[Section titled: [FromBody] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#frombody-attribute)

### \[FromBody\] attribute

Apply the `[FromBody]` attribute to a parameter to populate its properties from the body of an HTTP request. The ASP.NET Core runtime delegates the responsibility of reading the body to an input formatter. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

When `[FromBody]` is applied to a complex type parameter, any binding source attributes applied to its properties are ignored. For example, the following `Create` action specifies that its `pet` parameter is populated from the body:

C#

Copy

```csharp
public ActionResult<Pet> Create([FromBody] Pet pet)
```

The `Pet` class specifies that its `Breed` property is populated from a query string parameter:

C#

Copy

```csharp
public class Pet
{
    public string Name { get; set; } = null!;

    [FromQuery] // Attribute is ignored.
    public string Breed { get; set; } = null!;
}
```

In the preceding example:

- The `[FromQuery]` attribute is ignored.
- The `Breed` property is not populated from a query string parameter.

Input formatters read only the body and don't understand binding source attributes. If a suitable value is found in the body, that value is used to populate the `Breed` property.

Don't apply `[FromBody]` to more than one parameter per action method. Once the request stream is read by an input formatter, it's no longer available to be read again for binding other `[FromBody]` parameters.

[Section titled: Additional sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#additional-sources)

### Additional sources

Source data is provided to the model binding system by _value providers_. You can write and register custom value providers that get data for model binding from other sources. For example, you might want data from cookies or session state. To get data from a new source:

- Create a class that implements `IValueProvider`.
- Create a class that implements `IValueProviderFactory`.
- Register the factory class in `Program.cs`.

The sample includes a [value provider](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/6.x/ModelBindingSample/CookieValueProvider.cs) and [factory](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/6.x/ModelBindingSample/CookieValueProviderFactory.cs) example that gets values from cookies. Register custom value provider factories in `Program.cs`:

C#

Copy

```csharp
builder.Services.AddControllers(options =>
{
    options.ValueProviderFactories.Add(new CookieValueProviderFactory());
});
```

The preceding code puts the custom value provider after all built-in value providers. To make it the first in the list, call `Insert(0, new CookieValueProviderFactory())` instead of `Add`.

[Section titled: No source for a model property](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#no-source-for-a-model-property)

## No source for a model property

By default, a model state error isn't created if no value is found for a model property. The property is set to null or a default value:

- Nullable [simple](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) types are set to `null`.
- Non-nullable value types are set to `default(T)`. For example, a parameter `int id` is set to 0.
- For complex Types, model binding creates an instance by using the default constructor, without setting properties.
- Arrays are set to `Array.Empty<T>()`, except that `byte[]` arrays are set to `null`.

If model state should be invalidated when nothing is found in form fields for a model property, use the [`[BindRequired]`](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute) attribute.

Note that this `[BindRequired]` behavior applies to model binding from posted form data, not from JSON or XML data in a request body. Request body data is handled by [input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

[Section titled: Type conversion errors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#type-conversion-errors)

## Type conversion errors

If a source is found but can't be converted into the target type, model state is flagged as invalid. The target parameter or property is set to null or a default value, as noted in the previous section.

In an API controller that has the `[ApiController]` attribute, invalid model state results in an automatic HTTP 400 response.

In a Razor page, redisplay the page with an error message:

C#

Copy

```csharp
public IActionResult OnPost()
{
    if (!ModelState.IsValid)
    {
        return Page();
    }

    // ...

    return RedirectToPage("./Index");
}
```

When the page is redisplayed by the preceding code, the invalid input isn't shown in the form field. This is because the model property has been set to null or a default value. The invalid input does appear in an error message. If you want to redisplay the bad data in the form field, consider making the model property a string and doing the data conversion manually.

The same strategy is recommended if you don't want type conversion errors to result in model state errors. In that case, make the model property a string.

[Section titled: Simple types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simple-types)

## Simple types

See [Model binding simple and complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) for explanation of simple and complex types.

The simple types that the model binder can convert source strings into include the following:

- [Boolean](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.booleanconverter)
- [Byte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.byteconverter), [SByte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.sbyteconverter)
- [Char](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.charconverter)
- [DateOnly](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.dateonlyconverter)
- [DateTime](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeconverter)
- [DateTimeOffset](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeoffsetconverter)
- [Decimal](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.decimalconverter)
- [Double](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.doubleconverter)
- [Enum](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.enumconverter)
- [Guid](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.guidconverter)
- [Int16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int16converter), [Int32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int32converter), [Int64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int64converter)
- [Single](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.singleconverter)
- [TimeOnly](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.timeonlyconverter)
- [TimeSpan](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.timespanconverter)
- [UInt16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint16converter), [UInt32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint32converter), [UInt64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint64converter)
- [Uri](https://learn.microsoft.com/en-us/dotnet/api/system.uritypeconverter)
- [Version](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.versionconverter)

[Section titled: Bind with IParsable<T>.TryParse](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-with-iparsablettryparse)

## Bind with `IParsable<T>.TryParse`

The [`IParsable<TSelf>.TryParse`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1.tryparse#system-iparsable-1-tryparse(system-string-system-iformatprovider-0@)) API supports binding controller action parameter values:

C#

Copy

```csharp
public static bool TryParse (string? s, IFormatProvider? provider, out TSelf result);
```

The following `DateRange` class implements [`IParsable<TSelf>`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1) to support binding a date range:

C#

Copy

```csharp
public class DateRange : IParsable<DateRange>
{
    public DateOnly? From { get; init; }
    public DateOnly? To { get; init; }

    public static DateRange Parse(string value, IFormatProvider? provider)
    {
        if (!TryParse(value, provider, out var result))
        {
           throw new ArgumentException("Could not parse supplied value.", nameof(value));
        }

        return result;
    }

    public static bool TryParse(string? value,
                                IFormatProvider? provider, out DateRange dateRange)
    {
        var segments = value?.Split(',', StringSplitOptions.RemoveEmptyEntries
                                       | StringSplitOptions.TrimEntries);

        if (segments?.Length == 2
            && DateOnly.TryParse(segments[0], provider, out var fromDate)
            && DateOnly.TryParse(segments[1], provider, out var toDate))
        {
            dateRange = new DateRange { From = fromDate, To = toDate };
            return true;
        }

        dateRange = new DateRange { From = default, To = default };
        return false;
    }
}
```

The preceding code:

- Converts a string representing two dates to a `DateRange` object
- The model binder uses the [`IParsable<TSelf>.TryParse`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1.tryparse#system-iparsable-1-tryparse(system-string-system-iformatprovider-0@)) method to bind the `DateRange`.

The following controller action uses the `DateRange` class to bind a date range:

C#

Copy

```csharp
// GET /WeatherForecast/ByRange?range=7/24/2022,07/26/2022
public IActionResult ByRange([FromQuery] DateRange range)
{
    if (!ModelState.IsValid)
        return View("Error", ModelState.Values.SelectMany(v => v.Errors));

    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Where(wf => DateOnly.FromDateTime(wf.Date) >= range.From
                     && DateOnly.FromDateTime(wf.Date) <= range.To)
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d"),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int)(wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View("Index", weatherForecasts);
}
```

The following `Locale` class implements [`IParsable<TSelf>`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1) to support binding to `CultureInfo`:

C#

Copy

```csharp
public class Locale : CultureInfo, IParsable<Locale>
{
    public Locale(string culture) : base(culture)
    {
    }

    public static Locale Parse(string value, IFormatProvider? provider)
    {
        if (!TryParse(value, provider, out var result))
        {
           throw new ArgumentException("Could not parse supplied value.", nameof(value));
        }

        return result;
    }

    public static bool TryParse([NotNullWhen(true)] string? value,
                                IFormatProvider? provider, out Locale locale)
    {
        if (value is null)
        {
            locale = new Locale(CurrentCulture.Name);
            return false;
        }

        try
        {
            locale = new Locale(value);
            return true;
        }
        catch (CultureNotFoundException)
        {
            locale = new Locale(CurrentCulture.Name);
            return false;
        }
    }
}
```

The following controller action uses the `Locale` class to bind a `CultureInfo` string:

C#

Copy

```csharp
// GET /en-GB/WeatherForecast
public IActionResult Index([FromRoute] Locale locale)
{
    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d", locale),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int)(wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View(weatherForecasts);
}
```

The following controller action uses the `DateRange` and `Locale` classes to bind a date range with `CultureInfo`:

C#

Copy

```csharp
// GET /af-ZA/WeatherForecast/RangeByLocale?range=2022-07-24,2022-07-29
public IActionResult RangeByLocale([FromRoute] Locale locale, [FromQuery] string range)
{
    if (!ModelState.IsValid)
        return View("Error", ModelState.Values.SelectMany(v => v.Errors));

    if (!DateRange.TryParse(range, locale, out DateRange rangeResult))
    {
        ModelState.TryAddModelError(nameof(range),
            $"Invalid date range: {range} for locale {locale.DisplayName}");

        return View("Error", ModelState.Values.SelectMany(v => v.Errors));
    }

    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Where(wf => DateOnly.FromDateTime(wf.Date) >= rangeResult.From
                     && DateOnly.FromDateTime(wf.Date) <= rangeResult.To)
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d", locale),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int) (wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View("Index", weatherForecasts);
}
```

The [API sample app on GitHub](https://github.com/dotnet/AspNetCore.Docs/tree/main/aspnetcore/mvc/controllers/bind-tryparse/samples/7.0/BindUsingTryParse) shows the preceding sample for an API controller.

[Section titled: Bind with TryParse](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-with-tryparse)

### Bind with `TryParse`

The `TryParse` API supports binding controller action parameter values:

C#

Copy

```csharp
public static bool TryParse(string value, T out result);
public static bool TryParse(string value, IFormatProvider provider, T out result);
```

[`IParsable<T>.TryParse`](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#itp7) is the recommended approach for parameter binding because unlike `TryParse`, it doesn't depend on reflection.

The following `DateRangeTP` class implements `TryParse`:

C#

Copy

```csharp
public class DateRangeTP
{
    public DateOnly? From { get; }
    public DateOnly? To { get; }

    public DateRangeTP(string from, string to)
    {
        if (string.IsNullOrEmpty(from))
            throw new ArgumentNullException(nameof(from));
        if (string.IsNullOrEmpty(to))
            throw new ArgumentNullException(nameof(to));

        From = DateOnly.Parse(from);
        To = DateOnly.Parse(to);
    }

    public static bool TryParse(string? value, out DateRangeTP? result)
    {
        var range = value?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (range?.Length != 2)
        {
            result = default;
            return false;
        }

        result = new DateRangeTP(range[0], range[1]);
        return true;
    }
}
```

The following controller action uses the `DateRangeTP` class to bind a date range:

C#

Copy

```csharp
// GET /WeatherForecast/ByRangeTP?range=7/24/2022,07/26/2022
public IActionResult ByRangeTP([FromQuery] DateRangeTP range)
{
    if (!ModelState.IsValid)
        return View("Error", ModelState.Values.SelectMany(v => v.Errors));

    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Where(wf => DateOnly.FromDateTime(wf.Date) >= range.From
                     && DateOnly.FromDateTime(wf.Date) <= range.To)
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d"),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int)(wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View("Index", weatherForecasts);
}
```

[Section titled: Complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#complex-types)

## Complex types

A complex type must have a public default constructor and public writable properties to bind. When model binding occurs, the class is instantiated using the public default constructor.

Structs and other value types, including `record struct` types, aren't supported as complex type binding targets. Reflection doesn't report an implicit parameterless constructor for a struct, so model binding can't create the model instance. Value types also have copy-by-value semantics, which prevents the binder from setting properties on an instance after it's created. Binding a struct as a complex type throws an [InvalidOperationException](https://learn.microsoft.com/en-us/dotnet/api/system.invalidoperationexception). Use a class or a `record` class instead. A struct can still be bound as a [simple type](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simple-types) if it has a type converter or implements [`IParsable<TSelf>`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1), which is how types such as [Guid](https://learn.microsoft.com/en-us/dotnet/api/system.guid) and [DateTime](https://learn.microsoft.com/en-us/dotnet/api/system.datetime) are bound.

For each property of the complex type, [model binding looks through the sources for the name pattern](https://github.com/dotnet/aspnetcore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/ParameterBinder.cs#L115-L130) _prefix.property\_name_. If nothing is found, it looks for just _property\_name_ without the prefix. The decision to use the prefix isn't made per property. For example, with a query containing `?Instructor.Id=100&Name=foo`, bound to method `OnGet(Instructor instructor)`, the resulting object of type `Instructor` contains:

- `Id` set to `100`.
- `Name` set to `null`. Model binding expects `Instructor.Name` because `Instructor.Id` was used in the preceding query parameter.

Note

Documentation links to .NET reference source usually load the repository's default branch, which represents the current development for the next release of .NET. To select a tag for a specific release, use the **Switch branches or tags** dropdown list.

For binding to a parameter, the prefix is the parameter name. For binding to a `PageModel``public` property, the prefix is the property name. Some attributes have a `Prefix` property that lets you override the default usage of parameter or property name.

For example, suppose the complex type is the following `Instructor` class:

C#

Copy

```csharp
public class Instructor
{
    public int ID { get; set; }
    public string LastName { get; set; }
    public string FirstName { get; set; }
}
```

[Section titled: Prefix = parameter name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--parameter-name)

### Prefix = parameter name

If the model to be bound is a parameter named `instructorToUpdate`:

C#

Copy

```csharp
public IActionResult OnPost(int? id, Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `instructorToUpdate.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Prefix = property name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--property-name)

### Prefix = property name

If the model to be bound is a property named `Instructor` of the controller or `PageModel` class:

C#

Copy

```csharp
[BindProperty]
public Instructor Instructor { get; set; }
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Custom prefix](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-prefix)

### Custom prefix

If the model to be bound is a parameter named `instructorToUpdate` and a `Bind` attribute specifies `Instructor` as the prefix:

C#

Copy

```csharp
public IActionResult OnPost(
    int? id, [Bind(Prefix = "Instructor")] Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Attributes for complex type targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#attributes-for-complex-type-targets)

### Attributes for complex type targets

Several built-in attributes are available for controlling model binding of complex types:

- [`[Bind]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.bindattribute)
- [`[BindRequired]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.bindrequiredattribute)
- [`[BindNever]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.bindneverattribute)

Warning

These attributes affect model binding when posted form data is the source of values. They do _**not**_ affect input formatters, which process posted JSON and XML request bodies. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

[Section titled: [Bind] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-attribute)

### \[Bind\] attribute

Can be applied to a class or a method parameter. Specifies which properties of a model should be included in model binding. `[Bind]` does _**not**_ affect input formatters.

In the following example, only the specified properties of the `Instructor` model are bound when any handler or action method is called:

C#

Copy

```csharp
[Bind("LastName,FirstMidName,HireDate")]
public class Instructor
```

In the following example, only the specified properties of the `Instructor` model are bound when the `OnPost` method is called:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost(
    [Bind("LastName,FirstMidName,HireDate")] Instructor instructor)
```

The `[Bind]` attribute can be used to protect against overposting in _create_ scenarios. It doesn't work well in edit scenarios because excluded properties are set to null or a default value instead of being left unchanged. For protection against overposting, view models are recommended rather than the `[Bind]` attribute. For more information, see [Protect against overposting](https://learn.microsoft.com/en-us/aspnet/core/data/ef-mvc/crud?view=aspnetcore-10.0#overpost).

[Section titled: [ModelBinder] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#modelbinder-attribute)

### \[ModelBinder\] attribute

[ModelBinderAttribute](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinderattribute) can be applied to types, properties, or parameters. It allows specifying the type of model binder used to bind the specific instance or type. For example:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost(
    [ModelBinder<MyInstructorModelBinder>] Instructor instructor)
```

The `[ModelBinder]` attribute can also be used to change the name of a property or parameter when it's being model bound:

C#

Copy

```csharp
public class Instructor
{
    [ModelBinder(Name = "instructor_id")]
    public string Id { get; set; }

    // ...
}
```

[Section titled: [BindRequired] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute)

### \[BindRequired\] attribute

Causes model binding to add a model state error if binding cannot occur for a model's property. Here's an example:

C#

Copy

```csharp
public class InstructorBindRequired
{
    // ...

    [BindRequired]
    public DateTime HireDate { get; set; }
}
```

See also the discussion of the `[Required]` attribute in [Model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0#required-validation-on-the-server).

[Section titled: [BindNever] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindnever-attribute)

### \[BindNever\] attribute

Can be applied to a property or a type. Prevents model binding from setting a model's property. When applied to a type, the model binding system excludes all properties the type defines. Here's an example:

C#

Copy

```csharp
public class InstructorBindNever
{
    [BindNever]
    public int Id { get; set; }

    // ...
}
```

[Section titled: Collections](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#collections)

## Collections

For targets that are collections of simple types, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the parameter to be bound is an array named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, int[] selectedCourses)
```

- Form or query string data can be in one of the following formats:



Copy




```
selectedCourses=1050&selectedCourses=2000
```




Copy




```
selectedCourses[0]=1050&selectedCourses[1]=2000
```




Copy




```
[0]=1050&[1]=2000
```




Copy




```
selectedCourses[a]=1050&selectedCourses[b]=2000&selectedCourses.index=a&selectedCourses.index=b
```




Copy




```
[a]=1050&[b]=2000&index=a&index=b
```


Avoid binding a parameter or a property named `index` or `Index` if it is adjacent to a collection value. Model binding attempts to use `index` as the index for the collection which might result in incorrect binding. For example, consider the following action:

C#

Copy




```csharp
public IActionResult Post(string index, List<Product> products)
```


In the preceding code, the `index` query string parameter binds to the `index` method parameter and also is used to bind the product collection. Renaming the `index` parameter or using a model binding attribute to configure binding avoids this issue:

C#

Copy




```csharp
public IActionResult Post(string productIndex, List<Product> products)
```

- The following format is supported only in form data:



Copy




```
selectedCourses[]=1050&selectedCourses[]=2000
```

- For all of the preceding example formats, model binding passes an array of two items to the `selectedCourses` parameter:


  - selectedCourses\[0\]=1050
  - selectedCourses\[1\]=2000

Data formats that use subscript numbers (... \[0\] ... \[1\] ...) must ensure that they are numbered sequentially starting at zero. If there are any gaps in subscript numbering, all items after the gap are ignored. For example, if the subscripts are 0 and 2 instead of 0 and 1, the second item is ignored.

[Section titled: Dictionaries](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#dictionaries)

## Dictionaries

For `Dictionary` targets, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the target parameter is a `Dictionary<int, string>` named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, Dictionary<int, string> selectedCourses)
```

- The posted form or query string data can look like one of the following examples:



Copy




```
selectedCourses[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
selectedCourses[0].Key=1050&selectedCourses[0].Value=Chemistry&
selectedCourses[1].Key=2000&selectedCourses[1].Value=Economics
```




Copy




```
[0].Key=1050&[0].Value=Chemistry&[1].Key=2000&[1].Value=Economics
```

- For all of the preceding example formats, model binding passes a dictionary of two items to the `selectedCourses` parameter:

  - selectedCourses\["1050"\]="Chemistry"
  - selectedCourses\["2000"\]="Economics"

[Section titled: Constructor binding and record types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#constructor-binding-and-record-types)

## Constructor binding and record types

Model binding requires that complex types have a parameterless constructor. Both `System.Text.Json` and `Newtonsoft.Json` based input formatters support deserialization of classes that don't have a parameterless constructor.

Record types are a great way to succinctly represent data over the network. ASP.NET Core supports model binding and validating record types with a single constructor:

C#

Copy

```csharp
public record Person(
    [Required] string Name, [Range(0, 150)] int Age, [BindNever] int Id);

public class PersonController
{
    public IActionResult Index() => View();

    [HttpPost]
    public IActionResult Index(Person person)
    {
        // ...
    }
}
```

`Person/Index.cshtml`:

CSHTML

Copy

```cshtml
@model Person

<label>Name: <input asp-for="Name" /></label>
<br />
<label>Age: <input asp-for="Age" /></label>
```

When validating record types, the runtime searches for binding and validation metadata specifically on parameters rather than on properties.

The framework allows binding to and validating record types:

C#

Copy

```csharp
public record Person([Required] string Name, [Range(0, 100)] int Age);
```

For the preceding to work, the type must:

- Be a record type.
- Have exactly one public constructor.
- Contain parameters that have a property with the same name and type. The names must not differ by case.

[Section titled: POCOs without parameterless constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#pocos-without-parameterless-constructors)

### POCOs without parameterless constructors

POCOs that do not have parameterless constructors can't be bound.

The following code results in an exception saying that the type must have a parameterless constructor:

C#

Copy

```csharp
public class Person {
    public Person(string Name) { }
}
public record Person([Required] string Name, [Range(0, 100)] int Age)
{
    public Person(string Name) : this (Name, 0)
    {
    }
}
```

[Section titled: Record types with manually authored constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-with-manually-authored-constructors)

### Record types with manually authored constructors

Record types with manually authored constructors that look like primary constructors work

C#

Copy

```csharp
public record Person
{
    public Person([Required] string Name, [Range(0, 100)] int Age)
        => (this.Name, this.Age) = (Name, Age);

    public string Name { get; set; }
    public int Age { get; set; }
}
```

[Section titled: Record types, validation and binding metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-validation-and-binding-metadata)

### Record types, validation and binding metadata

For record types, validation and binding metadata on parameters is used. Any metadata on properties is ignored

C#

Copy

```csharp
public record Person (string Name, int Age)
{
   [BindProperty(Name = "SomeName")] // This does not get used
   [Required] // This does not get used
   public string Name { get; init; }
}
```

[Section titled: Validation and metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#validation-and-metadata)

### Validation and metadata

Validation uses metadata on the parameter but uses the property to read the value. In the ordinary case with primary constructors, the two would be identical. However, there are ways to defeat it:

C#

Copy

```csharp
public record Person([Required] string Name)
{
    private readonly string _name;

    // The following property is never null.
    // However this object could have been constructed as "new Person(null)".
    public string Name { get; init => _name = value ?? string.Empty; }
}
```

[Section titled: TryUpdateModel does not update parameters on a record type](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#tryupdatemodel-does-not-update-parameters-on-a-record-type)

### TryUpdateModel does not update parameters on a record type

C#

Copy

```csharp
public record Person(string Name)
{
    public int Age { get; set; }
}

var person = new Person("initial-name");
TryUpdateModel(person, ...);
```

In this case, MVC will not attempt to bind `Name` again. However, `Age` is allowed to be updated

[Section titled: Globalization behavior of model binding route data and query strings](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#globalization-behavior-of-model-binding-route-data-and-query-strings)

## Globalization behavior of model binding route data and query strings

The ASP.NET Core route value provider and query string value provider:

- Treat values as invariant culture.
- Expect that URLs are culture-invariant.

In contrast, values coming from form data undergo a culture-sensitive conversion. This is by design so that URLs are shareable across locales.

To make the ASP.NET Core route value provider and query string value provider undergo a culture-sensitive conversion:

- Inherit from [IValueProviderFactory](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.ivalueproviderfactory)
- Copy the code from [QueryStringValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs) or [RouteValueValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/RouteValueProviderFactory.cs)
- Replace the [culture value](https://github.com/dotnet/AspNetCore/blob/e625fe29b049c60242e8048b4ea743cca65aa7b5/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs#L30) passed to the value provider constructor with [CultureInfo.CurrentCulture](https://learn.microsoft.com/en-us/dotnet/api/system.globalization.cultureinfo.currentculture#system-globalization-cultureinfo-currentculture)
- Replace the default value provider factory in MVC options with your new one:

C#

Copy

```csharp
public class CultureQueryStringValueProviderFactory : IValueProviderFactory
{
    public Task CreateValueProviderAsync(ValueProviderFactoryContext context)
    {
        _ = context ?? throw new ArgumentNullException(nameof(context));

        var query = context.ActionContext.HttpContext.Request.Query;
        if (query?.Count > 0)
        {
            context.ValueProviders.Add(
                new QueryStringValueProvider(
                    BindingSource.Query,
                    query,
                    CultureInfo.CurrentCulture));
        }

        return Task.CompletedTask;
    }
}
```

C#

Copy

```csharp
builder.Services.AddControllers(options =>
{
    var index = options.ValueProviderFactories.IndexOf(
        options.ValueProviderFactories.OfType<QueryStringValueProviderFactory>()
            .Single());

    options.ValueProviderFactories[index] =
        new CultureQueryStringValueProviderFactory();
});
```

[Section titled: Special data types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#special-data-types)

## Special data types

There are some special data types that model binding can handle.

[Section titled: IFormFile and IFormFileCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#iformfile-and-iformfilecollection)

### IFormFile and IFormFileCollection

An uploaded file included in the HTTP request. Also supported is `IEnumerable<IFormFile>` for multiple files.

[Section titled: CancellationToken](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#cancellationtoken)

### CancellationToken

Actions can optionally bind a `CancellationToken` as a parameter. This binds [RequestAborted](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.http.httpcontext.requestaborted#microsoft-aspnetcore-http-httpcontext-requestaborted) that signals when the connection underlying the HTTP request is aborted. Actions can use this parameter to cancel long running async operations that are executed as part of the controller actions.

[Section titled: FormCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#formcollection)

### FormCollection

Used to retrieve all the values from posted form data.

[Section titled: Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters)

## Input formatters

Data in the request body can be in JSON, XML, or some other format. To parse this data, model binding uses an _input formatter_ that is configured to handle a particular content type. By default, ASP.NET Core includes JSON based input formatters for handling JSON data using [`System.Text.Json`](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json-overview). You can add other formatters for other content types.

The default JSON input formatter can be configured using the `AddJsonOptions` method:

C#

Copy

```csharp
builder.Services.AddControllers().AddJsonOptions(options =>
{
    // Configure property naming policy (camelCase)
    options.JsonSerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;

    // Add enum converter to serialize enums as strings
    options.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter());

    // Configure other JSON options
    options.JsonSerializerOptions.WriteIndented = true;
    options.JsonSerializerOptions.PropertyNameCaseInsensitive = true;
});
```

Common configuration options include:

- **Property naming policy** \- Configure camelCase or other naming conventions
- **Enum converters** \- Handle enum serialization as strings
- **Custom converters** \- Add type-specific serialization logic

ASP.NET Core selects input formatters based on the [Consumes](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.consumesattribute) attribute. If no attribute is present, it uses the [Content-Type header](https://www.w3.org/Protocols/rfc1341/4_Content-Type.html).

To use the built-in XML input formatters:

- In `Program.cs`, call [AddXmlSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmlserializerformatters) or [AddXmlDataContractSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmldatacontractserializerformatters).

C#

Copy




```csharp
builder.Services.AddControllers()
      .AddXmlSerializerFormatters();
```

- Apply the `Consumes` attribute to controller classes or action methods that should expect XML in the request body.

C#

Copy




```csharp
[HttpPost]
[Consumes("application/xml")]
public ActionResult<Pet> Create(Pet pet)
```


For more information, see [Introducing XML Serialization](https://learn.microsoft.com/en-us/dotnet/standard/serialization/introducing-xml-serialization).


[Section titled: Customize model binding with input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#customize-model-binding-with-input-formatters)

### Customize model binding with input formatters

An input formatter takes full responsibility for reading data from the request body. To customize this process, configure the APIs used by the input formatter. This section describes how to customize the `System.Text.Json`-based input formatter to understand a custom type named `ObjectId`.

Consider the following model, which contains a custom `ObjectId` property:

C#

Copy

```csharp
public class InstructorObjectId
{
    [Required]
    public ObjectId ObjectId { get; set; } = null!;
}
```

To customize the model binding process when using `System.Text.Json`, create a class derived from [JsonConverter<T>](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverter-1):

C#

Copy

```csharp
internal class ObjectIdConverter : JsonConverter<ObjectId>
{
    public override ObjectId Read(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => new(JsonSerializer.Deserialize<int>(ref reader, options));

    public override void Write(
        Utf8JsonWriter writer, ObjectId value, JsonSerializerOptions options)
        => writer.WriteNumberValue(value.Id);
}
```

To use a custom converter, apply the [JsonConverterAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverterattribute) attribute to the type. In the following example, the `ObjectId` type is configured with `ObjectIdConverter` as its custom converter:

C#

Copy

```csharp
[JsonConverter(typeof(ObjectIdConverter))]
public record ObjectId(int Id);
```

For more information, see [How to write custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json-converters-how-to).

[Section titled: Exclude specified types from model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#exclude-specified-types-from-model-binding)

## Exclude specified types from model binding

The model binding and validation systems' behavior is driven by [ModelMetadata](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelmetadata). You can customize `ModelMetadata` by adding a details provider to [MvcOptions.ModelMetadataDetailsProviders](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.mvcoptions.modelmetadatadetailsproviders#microsoft-aspnetcore-mvc-mvcoptions-modelmetadatadetailsproviders). Built-in details providers are available for disabling model binding or validation for specified types.

To disable model binding on all models of a specified type, add an [ExcludeBindingMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.metadata.excludebindingmetadataprovider) in `Program.cs`. For example, to disable model binding on all models of type `System.Version`:

C#

Copy

```csharp
builder.Services.AddRazorPages()
    .AddMvcOptions(options =>
    {
        options.ModelMetadataDetailsProviders.Add(
            new ExcludeBindingMetadataProvider(typeof(Version)));
        options.ModelMetadataDetailsProviders.Add(
            new SuppressChildValidationMetadataProvider(typeof(Guid)));
    });
```

To disable validation on properties of a specified type, add a [SuppressChildValidationMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.suppresschildvalidationmetadataprovider) in `Program.cs`. For example, to disable validation on properties of type `System.Guid`:

C#

Copy

```csharp
builder.Services.AddRazorPages()
    .AddMvcOptions(options =>
    {
        options.ModelMetadataDetailsProviders.Add(
            new ExcludeBindingMetadataProvider(typeof(Version)));
        options.ModelMetadataDetailsProviders.Add(
            new SuppressChildValidationMetadataProvider(typeof(Guid)));
    });
```

[Section titled: Custom model binders](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-model-binders)

## Custom model binders

You can extend model binding by writing a custom model binder and using the `[ModelBinder]` attribute to select it for a given target. Learn more about [custom model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/custom-model-binding?view=aspnetcore-10.0).

[Section titled: Manual model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#manual-model-binding)

## Manual model binding

Model binding can be invoked manually by using the [TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) method. The method is defined on both `ControllerBase` and `PageModel` classes. Method overloads let you specify the prefix and value provider to use. The method returns `false` if model binding fails. Here's an example:

C#

Copy

```csharp
if (await TryUpdateModelAsync(
    newInstructor,
    "Instructor",
    x => x.Name, x => x.HireDate!))
{
    _instructorStore.Add(newInstructor);
    return RedirectToPage("./Index");
}

return Page();
```

[TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) uses value providers to get data from the form body, query string, and route data. `TryUpdateModelAsync` is typically:

- Used with Razor Pages and MVC apps using controllers and views to prevent over-posting.
- Not used with a web API unless consumed from form data, query strings, and route data. Web API endpoints that consume JSON use [Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters) to deserialize the request body into an object.

For more information, see [TryUpdateModelAsync](https://learn.microsoft.com/en-us/aspnet/core/data/ef-rp/crud?view=aspnetcore-10.0#use-the-tryupdatemodelasync-method).

[Section titled: [FromServices] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#fromservices-attribute)

## \[FromServices\] attribute

This attribute's name follows the pattern of model binding attributes that specify a data source. But it's not about binding data from a value provider. It gets an instance of a type from the [dependency injection](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/dependency-injection?view=aspnetcore-10.0) container. Its purpose is to provide an alternative to constructor injection for when you need a service only if a particular method is called.

If an instance of the type isn't registered in the dependency injection container, the app throws an exception when attempting to bind the parameter. To make the parameter optional, use one of the following approaches:

- Make the parameter nullable.
- Set a default value for the parameter.

For nullable parameters, ensure that the parameter isn't `null` before accessing it.

[Section titled: Json+PipeReader deserialization in MVC](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#jsonpipereader-deserialization-in-mvc)

## Json+PipeReader deserialization in MVC

Starting in .NET 10, the following functional areas of ASP.NET Core use overloads of [JsonSerializer.DeserializeAsync](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.jsonserializer.deserializeasync) based on PipeReader instead of Stream:

- Minimal APIs (parameter binding, read request body)
- MVC (input formatters, model)
- The [HttpRequestJsonExtensions](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.http.httprequestjsonextensions) Extension methods to read the request body as JSON.

For most applications, a transition from Stream to PipeReader provides better performance without requiring changes in application code. But if your application has a custom converter, the converter might not handle [Utf8JsonReader.HasValueSequence](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.utf8jsonreader.hasvaluesequence#system-text-json-utf8jsonreader-hasvaluesequence) correctly. If it doesn't, the result could be errors such as [ArgumentOutOfRangeException](https://learn.microsoft.com/en-us/dotnet/api/system.argumentoutofrangeexception) or missing data when deserializing. You have the following options for getting your converter to work without PipeReader-related errors.

[Section titled: Option 1: Temporary workaround](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#option-1-temporary-workaround)

### Option 1: Temporary workaround

The quick workaround is to go back to using Stream without PipeReader support. To implement this option, set the "Microsoft.AspNetCore.UseStreamBasedJsonParsing" AppContext switch to "true". We recommend that you do this only as a temporary workaround, and update your converter to support `HasValueSequence` as soon as possible. The switch might be removed in .NET 11. Its only purpose was to give developers time to get their converters updated.

[Section titled: Option 2: A quick fix for JsonConverter implementations](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#option-2-a-quick-fix-for-jsonconverter-implementations)

### Option 2: A quick fix for `JsonConverter` implementations

For this fix, you allocate an array from the `ReadOnlySequence`. This example shows what the code would look like:

C#

Copy

```csharp
public override T? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
{
    var span = reader.HasValueSequence ? reader.ValueSequence.ToArray() : reader.ValueSpan;
    // previous code
}
```

[Section titled: Option 3: A more complicated but better performing fix](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#option-3-a-more-complicated-but-better-performing-fix)

### Option 3: A more complicated but better performing fix

This fix involves setting up a separate code path for the `ReadOnlySequence` handling:

C#

Copy

```csharp
public override T? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
{
    if (reader.HasValueSequence)
    {
        reader.ValueSequence;
        // ReadOnlySequence optimized path
    }
    else
    {
        reader.ValueSpan;
        // ReadOnlySpan optimized path
    }
}
```

For more information, see

- [System.Text.Json.Serialization.JsonConverter](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverter)
- [github.com/dotnet/aspnetcore/pull/62895](https://github.com/dotnet/aspnetcore/pull/62895)

[Section titled: Related content](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#related-content)

## Related content

- [View or download sample code](https://github.com/dotnet/AspNetCore.Docs/tree/main/aspnetcore/mvc/models/model-binding/samples) ( [how to download](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/?view=aspnetcore-10.0#how-to-download-a-sample))
- [Model validation in ASP.NET Core MVC](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0)
- [Custom Model Binding in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/custom-model-binding?view=aspnetcore-10.0)

This article explains what model binding is, how it works, and how to customize its behavior.

[Section titled: What is Model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#what-is-model-binding)

## What is Model binding

Controllers and Razor pages work with data that comes from HTTP requests. For example, route data may provide a record key, and posted form fields may provide values for the properties of the model. Writing code to retrieve each of these values and convert them from strings to .NET types would be tedious and error-prone. Model binding automates this process. The model binding system:

- Retrieves data from various sources such as route data, form fields, and query strings.
- Provides the data to controllers and Razor pages in method parameters and `public` properties.
- Converts string data to .NET types.
- Updates properties of complex types.

[Section titled: Example](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#example)

## Example

Suppose you have the following action method:

C#

Copy

```csharp
[HttpGet("{id}")]
public ActionResult<Pet> GetById(int id, bool dogsOnly)
```

And the app receives a request with this URL:

HTTP

Copy

```http
https://contoso.com/api/pets/2?DogsOnly=true
```

Model binding goes through the following steps after the routing system selects the action method:

- Finds the first parameter of `GetById`, an integer named `id`.
- Looks through the available sources in the HTTP request and finds `id` = "2" in route data.
- Converts the string "2" into integer 2.
- Finds the next parameter of `GetById`, a boolean named `dogsOnly`.
- Looks through the sources and finds "DogsOnly=true" in the query string. Name matching is not case-sensitive.
- Converts the string "true" into boolean `true`.

The framework then calls the `GetById` method, passing in 2 for the `id` parameter, and `true` for the `dogsOnly` parameter.

In the preceding example, the model binding targets are method parameters that are [simple](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) types. Targets may also be the properties of a complex type. After each property is successfully bound, [model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0) occurs for that property. The record of what data is bound to the model, and any binding or validation errors, is stored in [ControllerBase.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate) or [PageModel.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate). To find out if this process was successful, the app checks the [ModelState.IsValid](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelstatedictionary.isvalid#microsoft-aspnetcore-mvc-modelbinding-modelstatedictionary-isvalid) flag.

[Section titled: Targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#targets)

## Targets

Model binding tries to find values for the following kinds of targets:

- Parameters of the controller action method that a request is routed to.
- Parameters of the Razor Pages handler method that a request is routed to.
- Public (`public`) properties of a controller or `PageModel` class, if specified by attributes.

[Section titled: [BindProperty] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperty-attribute)

### \[BindProperty\] attribute

Can be applied to a `public` property of a controller or `PageModel` class to cause model binding to target that property:

C#

Copy

```csharp
public class EditModel : PageModel
{
    [BindProperty]
    public Instructor? Instructor { get; set; }

    // ...
}
```

[Section titled: [BindProperties] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperties-attribute)

### \[BindProperties\] attribute

Can be applied to a controller or `PageModel` class to tell model binding to target all `public` properties of the class:

C#

Copy

```csharp
[BindProperties]
public class CreateModel : PageModel
{
    public Instructor? Instructor { get; set; }

    // ...
}
```

[Section titled: Model binding for HTTP GET requests](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#model-binding-for-http-get-requests)

### Model binding for HTTP GET requests

By default, properties are not bound for HTTP GET requests. Typically, all you need for a GET request is a record ID parameter. The record ID is used to look up the item in the database. Therefore, there is no need to bind a property that holds an instance of the model. In scenarios where you do want properties bound to data from GET requests, set the `SupportsGet` property to `true`:

C#

Copy

```csharp
[BindProperty(Name = "ai_user", SupportsGet = true)]
public string? ApplicationInsightsCookie { get; set; }
```

[Section titled: Model binding simple and complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#model-binding-simple-and-complex-types)

## Model binding simple and complex types

Model binding uses specific definitions for the types it operates on. A _simple type_ is converted from a single string using [TypeConverter](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.typeconverter) or a `TryParse` method. A _complex type_ is converted from multiple input values. The framework determines the difference based on the existence of a `TypeConverter` or `TryParse`. We recommend creating a type converter or using `TryParse` for a `string` to `SomeType` conversion that doesn't require external resources or multiple inputs.

[Section titled: Sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#sources)

## Sources

By default, model binding gets data in the form of key-value pairs from the following sources in an HTTP request:

1. Form fields
2. The request body (For [controllers that have the \[ApiController\] attribute](https://learn.microsoft.com/en-us/aspnet/core/web-api/?view=aspnetcore-10.0#binding-source-parameter-inference).)
3. Route data
4. Query string parameters
5. Uploaded files

For each target parameter or property, the sources are scanned in the order indicated in the preceding list. There are a few exceptions:

- Route data and query string values are used only for [simple](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) types.
- Uploaded files are bound only to target types that implement `IFormFile` or `IEnumerable<IFormFile>`.

If the default source is not correct, use one of the following attributes to specify the source:

- [`[FromQuery]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromqueryattribute) \- Gets values from the query string.
- [`[FromRoute]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromrouteattribute) \- Gets values from route data.
- [`[FromForm]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromformattribute) \- Gets values from posted form fields.
- [`[FromBody]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.frombodyattribute) \- Gets values from the request body.
- [`[FromHeader]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromheaderattribute) \- Gets values from HTTP headers.

These attributes:

- Are added to model properties individually and not to the model class, as in the following example:

C#

Copy




```csharp
public class Instructor
{
      public int Id { get; set; }

      [FromQuery(Name = "Note")]
      public string? NoteFromQueryString { get; set; }

      // ...
}
```

- Optionally accept a model name value in the constructor. This option is provided in case the property name doesn't match the value in the request. For instance, the value in the request might be a header with a hyphen in its name, as in the following example:

C#

Copy




```csharp
public void OnGet([FromHeader(Name = "Accept-Language")] string language)
```


[Section titled: [FromBody] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#frombody-attribute)

### \[FromBody\] attribute

Apply the `[FromBody]` attribute to a parameter to populate its properties from the body of an HTTP request. The ASP.NET Core runtime delegates the responsibility of reading the body to an input formatter. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

When `[FromBody]` is applied to a complex type parameter, any binding source attributes applied to its properties are ignored. For example, the following `Create` action specifies that its `pet` parameter is populated from the body:

C#

Copy

```csharp
public ActionResult<Pet> Create([FromBody] Pet pet)
```

The `Pet` class specifies that its `Breed` property is populated from a query string parameter:

C#

Copy

```csharp
public class Pet
{
    public string Name { get; set; } = null!;

    [FromQuery] // Attribute is ignored.
    public string Breed { get; set; } = null!;
}
```

In the preceding example:

- The `[FromQuery]` attribute is ignored.
- The `Breed` property is not populated from a query string parameter.

Input formatters read only the body and don't understand binding source attributes. If a suitable value is found in the body, that value is used to populate the `Breed` property.

Don't apply `[FromBody]` to more than one parameter per action method. Once the request stream is read by an input formatter, it's no longer available to be read again for binding other `[FromBody]` parameters.

[Section titled: Additional sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#additional-sources)

### Additional sources

Source data is provided to the model binding system by _value providers_. You can write and register custom value providers that get data for model binding from other sources. For example, you might want data from cookies or session state. To get data from a new source:

- Create a class that implements `IValueProvider`.
- Create a class that implements `IValueProviderFactory`.
- Register the factory class in `Program.cs`.

The sample includes a [value provider](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/6.x/ModelBindingSample/CookieValueProvider.cs) and [factory](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/6.x/ModelBindingSample/CookieValueProviderFactory.cs) example that gets values from cookies. Register custom value provider factories in `Program.cs`:

C#

Copy

```csharp
builder.Services.AddControllers(options =>
{
    options.ValueProviderFactories.Add(new CookieValueProviderFactory());
});
```

The preceding code puts the custom value provider after all built-in value providers. To make it the first in the list, call `Insert(0, new CookieValueProviderFactory())` instead of `Add`.

[Section titled: No source for a model property](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#no-source-for-a-model-property)

## No source for a model property

By default, a model state error isn't created if no value is found for a model property. The property is set to null or a default value:

- Nullable [simple](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) types are set to `null`.
- Non-nullable value types are set to `default(T)`. For example, a parameter `int id` is set to 0.
- For complex Types, model binding creates an instance by using the default constructor, without setting properties.
- Arrays are set to `Array.Empty<T>()`, except that `byte[]` arrays are set to `null`.

If model state should be invalidated when nothing is found in form fields for a model property, use the [`[BindRequired]`](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute) attribute.

Note that this `[BindRequired]` behavior applies to model binding from posted form data, not to JSON or XML data in a request body. Request body data is handled by [input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

[Section titled: Type conversion errors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#type-conversion-errors)

## Type conversion errors

If a source is found but can't be converted into the target type, model state is flagged as invalid. The target parameter or property is set to null or a default value, as noted in the previous section.

In an API controller that has the `[ApiController]` attribute, invalid model state results in an automatic HTTP 400 response.

In a Razor page, redisplay the page with an error message:

C#

Copy

```csharp
public IActionResult OnPost()
{
    if (!ModelState.IsValid)
    {
        return Page();
    }

    // ...

    return RedirectToPage("./Index");
}
```

When the page is redisplayed by the preceding code, the invalid input isn't shown in the form field. This is because the model property has been set to null or a default value. The invalid input does appear in an error message. If you want to redisplay the bad data in the form field, consider making the model property a string and doing the data conversion manually.

The same strategy is recommended if you don't want type conversion errors to result in model state errors. In that case, make the model property a string.

[Section titled: Simple types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simple-types)

## Simple types

See [Model binding simple and complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simp-comp7) for explanation of simple and complex types.

The simple types that the model binder can convert source strings into include the following:

- [Boolean](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.booleanconverter)
- [Byte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.byteconverter), [SByte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.sbyteconverter)
- [Char](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.charconverter)
- [DateOnly](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.dateonlyconverter)
- [DateTime](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeconverter)
- [DateTimeOffset](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeoffsetconverter)
- [Decimal](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.decimalconverter)
- [Double](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.doubleconverter)
- [Enum](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.enumconverter)
- [Guid](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.guidconverter)
- [Int16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int16converter), [Int32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int32converter), [Int64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int64converter)
- [Single](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.singleconverter)
- [TimeOnly](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.timeonlyconverter)
- [TimeSpan](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.timespanconverter)
- [UInt16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint16converter), [UInt32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint32converter), [UInt64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint64converter)
- [Uri](https://learn.microsoft.com/en-us/dotnet/api/system.uritypeconverter)
- [Version](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.versionconverter)

[Section titled: Bind with IParsable<T>.TryParse](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-with-iparsablettryparse)

## Bind with `IParsable<T>.TryParse`

The [`IParsable<TSelf>.TryParse`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1.tryparse#system-iparsable-1-tryparse(system-string-system-iformatprovider-0@)) API supports binding controller action parameter values:

C#

Copy

```csharp
public static bool TryParse (string? s, IFormatProvider? provider, out TSelf result);
```

The following `DateRange` class implements [`IParsable<TSelf>`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1) to support binding a date range:

C#

Copy

```csharp
public class DateRange : IParsable<DateRange>
{
    public DateOnly? From { get; init; }
    public DateOnly? To { get; init; }

    public static DateRange Parse(string value, IFormatProvider? provider)
    {
        if (!TryParse(value, provider, out var result))
        {
           throw new ArgumentException("Could not parse supplied value.", nameof(value));
        }

        return result;
    }

    public static bool TryParse(string? value,
                                IFormatProvider? provider, out DateRange dateRange)
    {
        var segments = value?.Split(',', StringSplitOptions.RemoveEmptyEntries
                                       | StringSplitOptions.TrimEntries);

        if (segments?.Length == 2
            && DateOnly.TryParse(segments[0], provider, out var fromDate)
            && DateOnly.TryParse(segments[1], provider, out var toDate))
        {
            dateRange = new DateRange { From = fromDate, To = toDate };
            return true;
        }

        dateRange = new DateRange { From = default, To = default };
        return false;
    }
}
```

The preceding code:

- Converts a string representing two dates to a `DateRange` object
- The model binder uses the [`IParsable<TSelf>.TryParse`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1.tryparse#system-iparsable-1-tryparse(system-string-system-iformatprovider-0@)) method to bind the `DateRange`.

The following controller action uses the `DateRange` class to bind a date range:

C#

Copy

```csharp
// GET /WeatherForecast/ByRange?range=7/24/2022,07/26/2022
public IActionResult ByRange([FromQuery] DateRange range)
{
    if (!ModelState.IsValid)
        return View("Error", ModelState.Values.SelectMany(v => v.Errors));

    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Where(wf => DateOnly.FromDateTime(wf.Date) >= range.From
                     && DateOnly.FromDateTime(wf.Date) <= range.To)
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d"),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int)(wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View("Index", weatherForecasts);
}
```

The following `Locale` class implements [`IParsable<TSelf>`](https://learn.microsoft.com/en-us/dotnet/api/system.iparsable-1) to support binding to `CultureInfo`:

C#

Copy

```csharp
public class Locale : CultureInfo, IParsable<Locale>
{
    public Locale(string culture) : base(culture)
    {
    }

    public static Locale Parse(string value, IFormatProvider? provider)
    {
        if (!TryParse(value, provider, out var result))
        {
           throw new ArgumentException("Could not parse supplied value.", nameof(value));
        }

        return result;
    }

    public static bool TryParse([NotNullWhen(true)] string? value,
                                IFormatProvider? provider, out Locale locale)
    {
        if (value is null)
        {
            locale = new Locale(CurrentCulture.Name);
            return false;
        }

        try
        {
            locale = new Locale(value);
            return true;
        }
        catch (CultureNotFoundException)
        {
            locale = new Locale(CurrentCulture.Name);
            return false;
        }
    }
}
```

The following controller action uses the `Locale` class to bind a `CultureInfo` string:

C#

Copy

```csharp
// GET /en-GB/WeatherForecast
public IActionResult Index([FromRoute] Locale locale)
{
    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d", locale),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int)(wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View(weatherForecasts);
}
```

The following controller action uses the `DateRange` and `Locale` classes to bind a date range with `CultureInfo`:

C#

Copy

```csharp
// GET /af-ZA/WeatherForecast/RangeByLocale?range=2022-07-24,2022-07-29
public IActionResult RangeByLocale([FromRoute] Locale locale, [FromQuery] string range)
{
    if (!ModelState.IsValid)
        return View("Error", ModelState.Values.SelectMany(v => v.Errors));

    if (!DateRange.TryParse(range, locale, out DateRange rangeResult))
    {
        ModelState.TryAddModelError(nameof(range),
            $"Invalid date range: {range} for locale {locale.DisplayName}");

        return View("Error", ModelState.Values.SelectMany(v => v.Errors));
    }

    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Where(wf => DateOnly.FromDateTime(wf.Date) >= rangeResult.From
                     && DateOnly.FromDateTime(wf.Date) <= rangeResult.To)
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d", locale),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int) (wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View("Index", weatherForecasts);
}
```

The [API sample app on GitHub](https://github.com/dotnet/AspNetCore.Docs/tree/main/aspnetcore/mvc/controllers/bind-tryparse/samples/7.0/BindUsingTryParse) shows the preceding sample for an API controller.

[Section titled: Bind with TryParse](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-with-tryparse)

### Bind with `TryParse`

The `TryParse` API supports binding controller action parameter values:

C#

Copy

```csharp
public static bool TryParse(string value, T out result);
public static bool TryParse(string value, IFormatProvider provider, T out result);
```

[`IParsable<T>.TryParse`](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#itp7) is the recommended approach for parameter binding because unlike `TryParse`, it doesn't depend on reflection.

The following `DateRangeTP` class implements `TryParse`:

C#

Copy

```csharp
public class DateRangeTP
{
    public DateOnly? From { get; }
    public DateOnly? To { get; }

    public DateRangeTP(string from, string to)
    {
        if (string.IsNullOrEmpty(from))
            throw new ArgumentNullException(nameof(from));
        if (string.IsNullOrEmpty(to))
            throw new ArgumentNullException(nameof(to));

        From = DateOnly.Parse(from);
        To = DateOnly.Parse(to);
    }

    public static bool TryParse(string? value, out DateRangeTP? result)
    {
        var range = value?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (range?.Length != 2)
        {
            result = default;
            return false;
        }

        result = new DateRangeTP(range[0], range[1]);
        return true;
    }
}
```

The following controller action uses the `DateRangeTP` class to bind a date range:

C#

Copy

```csharp
// GET /WeatherForecast/ByRangeTP?range=7/24/2022,07/26/2022
public IActionResult ByRangeTP([FromQuery] DateRangeTP range)
{
    if (!ModelState.IsValid)
        return View("Error", ModelState.Values.SelectMany(v => v.Errors));

    var weatherForecasts = Enumerable
        .Range(1, 5).Select(index => new WeatherForecast
        {
            Date = DateTime.Now.AddDays(index),
            TemperatureC = Random.Shared.Next(-20, 55),
            Summary = Summaries[Random.Shared.Next(Summaries.Length)]
        })
        .Where(wf => DateOnly.FromDateTime(wf.Date) >= range.From
                     && DateOnly.FromDateTime(wf.Date) <= range.To)
        .Select(wf => new WeatherForecastViewModel
        {
            Date = wf.Date.ToString("d"),
            TemperatureC = wf.TemperatureC,
            TemperatureF = 32 + (int)(wf.TemperatureC / 0.5556),
            Summary = wf.Summary
        });

    return View("Index", weatherForecasts);
}
```

[Section titled: Complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#complex-types)

## Complex types

A complex type must have a public default constructor and public writable properties to bind. When model binding occurs, the class is instantiated using the public default constructor.

For each property of the complex type, [model binding looks through the sources for the name pattern](https://github.com/dotnet/aspnetcore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/ParameterBinder.cs#L115-L130) _prefix.property\_name_. If nothing is found, it looks for just _property\_name_ without the prefix. The decision to use the prefix isn't made per property. For example, with a query containing `?Instructor.Id=100&Name=foo`, bound to method `OnGet(Instructor instructor)`, the resulting object of type `Instructor` contains:

- `Id` set to `100`.
- `Name` set to `null`. Model binding expects `Instructor.Name` because `Instructor.Id` was used in the preceding query parameter.

Note

Documentation links to .NET reference source usually load the repository's default branch, which represents the current development for the next release of .NET. To select a tag for a specific release, use the **Switch branches or tags** dropdown list.

For binding to a parameter, the prefix is the parameter name. For binding to a `PageModel``public` property, the prefix is the property name. Some attributes have a `Prefix` property that lets you override the default usage of parameter or property name.

For example, suppose the complex type is the following `Instructor` class:

C#

Copy

```csharp
public class Instructor
{
    public int ID { get; set; }
    public string LastName { get; set; }
    public string FirstName { get; set; }
}
```

[Section titled: Prefix = parameter name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--parameter-name)

### Prefix = parameter name

If the model to be bound is a parameter named `instructorToUpdate`:

C#

Copy

```csharp
public IActionResult OnPost(int? id, Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `instructorToUpdate.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Prefix = property name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--property-name)

### Prefix = property name

If the model to be bound is a property named `Instructor` of the controller or `PageModel` class:

C#

Copy

```csharp
[BindProperty]
public Instructor Instructor { get; set; }
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Custom prefix](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-prefix)

### Custom prefix

If the model to be bound is a parameter named `instructorToUpdate` and a `Bind` attribute specifies `Instructor` as the prefix:

C#

Copy

```csharp
public IActionResult OnPost(
    int? id, [Bind(Prefix = "Instructor")] Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Attributes for complex type targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#attributes-for-complex-type-targets)

### Attributes for complex type targets

Several built-in attributes are available for controlling model binding of complex types:

- [`[Bind]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.bindattribute)
- [`[BindRequired]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.bindrequiredattribute)
- [`[BindNever]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.bindneverattribute)

Warning

These attributes affect model binding when posted form data is the source of values. They do _**not**_ affect input formatters, which process posted JSON and XML request bodies. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

[Section titled: [Bind] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-attribute)

### \[Bind\] attribute

Can be applied to a class or a method parameter. Specifies which properties of a model should be included in model binding. `[Bind]` does _**not**_ affect input formatters.

In the following example, only the specified properties of the `Instructor` model are bound when any handler or action method is called:

C#

Copy

```csharp
[Bind("LastName,FirstMidName,HireDate")]
public class Instructor
```

In the following example, only the specified properties of the `Instructor` model are bound when the `OnPost` method is called:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost(
    [Bind("LastName,FirstMidName,HireDate")] Instructor instructor)
```

The `[Bind]` attribute can be used to protect against overposting in _create_ scenarios. It doesn't work well in edit scenarios because excluded properties are set to null or a default value instead of being left unchanged. For protection against overposting, view models are recommended rather than the `[Bind]` attribute. For more information, see [Protect against overposting](https://learn.microsoft.com/en-us/aspnet/core/data/ef-mvc/crud?view=aspnetcore-10.0#overpost).

[Section titled: [ModelBinder] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#modelbinder-attribute)

### \[ModelBinder\] attribute

[ModelBinderAttribute](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinderattribute) can be applied to types, properties, or parameters. It allows specifying the type of model binder used to bind the specific instance or type. For example:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost(
    [ModelBinder(typeof(MyInstructorModelBinder))] Instructor instructor)
```

The `[ModelBinder]` attribute can also be used to change the name of a property or parameter when it's being model bound:

C#

Copy

```csharp
public class Instructor
{
    [ModelBinder(Name = "instructor_id")]
    public string Id { get; set; }

    // ...
}
```

[Section titled: [BindRequired] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute)

### \[BindRequired\] attribute

Causes model binding to add a model state error if binding cannot occur for a model's property. Here's an example:

C#

Copy

```csharp
public class InstructorBindRequired
{
    // ...

    [BindRequired]
    public DateTime HireDate { get; set; }
}
```

See also the discussion of the `[Required]` attribute in [Model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0#required-validation-on-the-server).

[Section titled: [BindNever] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindnever-attribute)

### \[BindNever\] attribute

Can be applied to a property or a type. Prevents model binding from setting a model's property. When applied to a type, the model binding system excludes all properties the type defines. Here's an example:

C#

Copy

```csharp
public class InstructorBindNever
{
    [BindNever]
    public int Id { get; set; }

    // ...
}
```

[Section titled: Collections](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#collections)

## Collections

For targets that are collections of simple types, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the parameter to be bound is an array named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, int[] selectedCourses)
```

- Form or query string data can be in one of the following formats:



Copy




```
selectedCourses=1050&selectedCourses=2000
```




Copy




```
selectedCourses[0]=1050&selectedCourses[1]=2000
```




Copy




```
[0]=1050&[1]=2000
```




Copy




```
selectedCourses[a]=1050&selectedCourses[b]=2000&selectedCourses.index=a&selectedCourses.index=b
```




Copy




```
[a]=1050&[b]=2000&index=a&index=b
```


Avoid binding a parameter or a property named `index` or `Index` if it is adjacent to a collection value. Model binding attempts to use `index` as the index for the collection which might result in incorrect binding. For example, consider the following action:

C#

Copy




```csharp
public IActionResult Post(string index, List<Product> products)
```


In the preceding code, the `index` query string parameter binds to the `index` method parameter and also is used to bind the product collection. Renaming the `index` parameter or using a model binding attribute to configure binding avoids this issue:

C#

Copy




```csharp
public IActionResult Post(string productIndex, List<Product> products)
```

- The following format is supported only in form data:



Copy




```
selectedCourses[]=1050&selectedCourses[]=2000
```

- For all of the preceding example formats, model binding passes an array of two items to the `selectedCourses` parameter:


  - selectedCourses\[0\]=1050
  - selectedCourses\[1\]=2000

Data formats that use subscript numbers (... \[0\] ... \[1\] ...) must ensure that they are numbered sequentially starting at zero. If there are any gaps in subscript numbering, all items after the gap are ignored. For example, if the subscripts are 0 and 2 instead of 0 and 1, the second item is ignored.

[Section titled: Dictionaries](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#dictionaries)

## Dictionaries

For `Dictionary` targets, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the target parameter is a `Dictionary<int, string>` named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, Dictionary<int, string> selectedCourses)
```

- The posted form or query string data can look like one of the following examples:



Copy




```
selectedCourses[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
selectedCourses[0].Key=1050&selectedCourses[0].Value=Chemistry&
selectedCourses[1].Key=2000&selectedCourses[1].Value=Economics
```




Copy




```
[0].Key=1050&[0].Value=Chemistry&[1].Key=2000&[1].Value=Economics
```

- For all of the preceding example formats, model binding passes a dictionary of two items to the `selectedCourses` parameter:

  - selectedCourses\["1050"\]="Chemistry"
  - selectedCourses\["2000"\]="Economics"

[Section titled: Constructor binding and record types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#constructor-binding-and-record-types)

## Constructor binding and record types

Model binding requires that complex types have a parameterless constructor. Both `System.Text.Json` and `Newtonsoft.Json` based input formatters support deserialization of classes that don't have a parameterless constructor.

Record types are a great way to succinctly represent data over the network. ASP.NET Core supports model binding and validating record types with a single constructor:

C#

Copy

```csharp
public record Person(
    [Required] string Name, [Range(0, 150)] int Age, [BindNever] int Id);

public class PersonController
{
    public IActionResult Index() => View();

    [HttpPost]
    public IActionResult Index(Person person)
    {
        // ...
    }
}
```

`Person/Index.cshtml`:

CSHTML

Copy

```cshtml
@model Person

<label>Name: <input asp-for="Name" /></label>
<br />
<label>Age: <input asp-for="Age" /></label>
```

When validating record types, the runtime searches for binding and validation metadata specifically on parameters rather than on properties.

The framework allows binding to and validating record types:

C#

Copy

```csharp
public record Person([Required] string Name, [Range(0, 100)] int Age);
```

For the preceding to work, the type must:

- Be a record type.
- Have exactly one public constructor.
- Contain parameters that have a property with the same name and type. The names must not differ by case.

[Section titled: POCOs without parameterless constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#pocos-without-parameterless-constructors)

### POCOs without parameterless constructors

POCOs that do not have parameterless constructors can't be bound.

The following code results in an exception saying that the type must have a parameterless constructor:

C#

Copy

```csharp
public class Person(string Name)

public record Person([Required] string Name, [Range(0, 100)] int Age)
{
    public Person(string Name) : this (Name, 0);
}
```

[Section titled: Record types with manually authored constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-with-manually-authored-constructors)

### Record types with manually authored constructors

Record types with manually authored constructors that look like primary constructors work

C#

Copy

```csharp
public record Person
{
    public Person([Required] string Name, [Range(0, 100)] int Age)
        => (this.Name, this.Age) = (Name, Age);

    public string Name { get; set; }
    public int Age { get; set; }
}
```

[Section titled: Record types, validation and binding metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-validation-and-binding-metadata)

### Record types, validation and binding metadata

For record types, validation and binding metadata on parameters is used. Any metadata on properties is ignored

C#

Copy

```csharp
public record Person (string Name, int Age)
{
   [BindProperty(Name = "SomeName")] // This does not get used
   [Required] // This does not get used
   public string Name { get; init; }
}
```

[Section titled: Validation and metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#validation-and-metadata)

### Validation and metadata

Validation uses metadata on the parameter but uses the property to read the value. In the ordinary case with primary constructors, the two would be identical. However, there are ways to defeat it:

C#

Copy

```csharp
public record Person([Required] string Name)
{
    private readonly string _name;

    // The following property is never null.
    // However this object could have been constructed as "new Person(null)".
    public string Name { get; init => _name = value ?? string.Empty; }
}
```

[Section titled: TryUpdateModel does not update parameters on a record type](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#tryupdatemodel-does-not-update-parameters-on-a-record-type)

### TryUpdateModel does not update parameters on a record type

C#

Copy

```csharp
public record Person(string Name)
{
    public int Age { get; set; }
}

var person = new Person("initial-name");
TryUpdateModel(person, ...);
```

In this case, MVC will not attempt to bind `Name` again. However, `Age` is allowed to be updated

[Section titled: Globalization behavior of model binding route data and query strings](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#globalization-behavior-of-model-binding-route-data-and-query-strings)

## Globalization behavior of model binding route data and query strings

The ASP.NET Core route value provider and query string value provider:

- Treat values as invariant culture.
- Expect that URLs are culture-invariant.

In contrast, values coming from form data undergo a culture-sensitive conversion. This is by design so that URLs are shareable across locales.

To make the ASP.NET Core route value provider and query string value provider undergo a culture-sensitive conversion:

- Inherit from [IValueProviderFactory](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.ivalueproviderfactory)
- Copy the code from [QueryStringValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs) or [RouteValueValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/RouteValueProviderFactory.cs)
- Replace the [culture value](https://github.com/dotnet/AspNetCore/blob/e625fe29b049c60242e8048b4ea743cca65aa7b5/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs#L30) passed to the value provider constructor with [CultureInfo.CurrentCulture](https://learn.microsoft.com/en-us/dotnet/api/system.globalization.cultureinfo.currentculture#system-globalization-cultureinfo-currentculture)
- Replace the default value provider factory in MVC options with your new one:

C#

Copy

```csharp
public class CultureQueryStringValueProviderFactory : IValueProviderFactory
{
    public Task CreateValueProviderAsync(ValueProviderFactoryContext context)
    {
        _ = context ?? throw new ArgumentNullException(nameof(context));

        var query = context.ActionContext.HttpContext.Request.Query;
        if (query?.Count > 0)
        {
            context.ValueProviders.Add(
                new QueryStringValueProvider(
                    BindingSource.Query,
                    query,
                    CultureInfo.CurrentCulture));
        }

        return Task.CompletedTask;
    }
}
```

C#

Copy

```csharp
builder.Services.AddControllers(options =>
{
    var index = options.ValueProviderFactories.IndexOf(
        options.ValueProviderFactories.OfType<QueryStringValueProviderFactory>()
            .Single());

    options.ValueProviderFactories[index] =
        new CultureQueryStringValueProviderFactory();
});
```

[Section titled: Special data types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#special-data-types)

## Special data types

There are some special data types that model binding can handle.

[Section titled: IFormFile and IFormFileCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#iformfile-and-iformfilecollection)

### IFormFile and IFormFileCollection

An uploaded file included in the HTTP request. Also supported is `IEnumerable<IFormFile>` for multiple files.

[Section titled: CancellationToken](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#cancellationtoken)

### CancellationToken

Actions can optionally bind a `CancellationToken` as a parameter. This binds [RequestAborted](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.http.httpcontext.requestaborted#microsoft-aspnetcore-http-httpcontext-requestaborted) that signals when the connection underlying the HTTP request is aborted. Actions can use this parameter to cancel long running async operations that are executed as part of the controller actions.

[Section titled: FormCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#formcollection)

### FormCollection

Used to retrieve all the values from posted form data.

[Section titled: Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters)

## Input formatters

Data in the request body can be in JSON, XML, or some other format. To parse this data, model binding uses an _input formatter_ that is configured to handle a particular content type. By default, ASP.NET Core includes JSON based input formatters for handling JSON data. You can add other formatters for other content types.

ASP.NET Core selects input formatters based on the [Consumes](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.consumesattribute) attribute. If no attribute is present, it uses the [Content-Type header](https://www.w3.org/Protocols/rfc1341/4_Content-Type.html).

To use the built-in XML input formatters:

- In `Program.cs`, call [AddXmlSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmlserializerformatters) or [AddXmlDataContractSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmldatacontractserializerformatters).

C#

Copy




```csharp
builder.Services.AddControllers()
      .AddXmlSerializerFormatters();
```

- Apply the `Consumes` attribute to controller classes or action methods that should expect XML in the request body.

C#

Copy




```csharp
[HttpPost]
[Consumes("application/xml")]
public ActionResult<Pet> Create(Pet pet)
```


For more information, see [Introducing XML Serialization](https://learn.microsoft.com/en-us/dotnet/standard/serialization/introducing-xml-serialization).


[Section titled: Customize model binding with input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#customize-model-binding-with-input-formatters)

### Customize model binding with input formatters

An input formatter takes full responsibility for reading data from the request body. To customize this process, configure the APIs used by the input formatter. This section describes how to customize the `System.Text.Json`-based input formatter to understand a custom type named `ObjectId`.

Consider the following model, which contains a custom `ObjectId` property:

C#

Copy

```csharp
public class InstructorObjectId
{
    [Required]
    public ObjectId ObjectId { get; set; } = null!;
}
```

To customize the model binding process when using `System.Text.Json`, create a class derived from [JsonConverter<T>](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverter-1):

C#

Copy

```csharp
internal class ObjectIdConverter : JsonConverter<ObjectId>
{
    public override ObjectId Read(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => new(JsonSerializer.Deserialize<int>(ref reader, options));

    public override void Write(
        Utf8JsonWriter writer, ObjectId value, JsonSerializerOptions options)
        => writer.WriteNumberValue(value.Id);
}
```

To use a custom converter, apply the [JsonConverterAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverterattribute) attribute to the type. In the following example, the `ObjectId` type is configured with `ObjectIdConverter` as its custom converter:

C#

Copy

```csharp
[JsonConverter(typeof(ObjectIdConverter))]
public record ObjectId(int Id);
```

For more information, see [How to write custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json-converters-how-to).

[Section titled: Exclude specified types from model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#exclude-specified-types-from-model-binding)

## Exclude specified types from model binding

The model binding and validation systems' behavior is driven by [ModelMetadata](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelmetadata). You can customize `ModelMetadata` by adding a details provider to [MvcOptions.ModelMetadataDetailsProviders](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.mvcoptions.modelmetadatadetailsproviders#microsoft-aspnetcore-mvc-mvcoptions-modelmetadatadetailsproviders). Built-in details providers are available for disabling model binding or validation for specified types.

To disable model binding on all models of a specified type, add an [ExcludeBindingMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.metadata.excludebindingmetadataprovider) in `Program.cs`. For example, to disable model binding on all models of type `System.Version`:

C#

Copy

```csharp
builder.Services.AddRazorPages()
    .AddMvcOptions(options =>
    {
        options.ModelMetadataDetailsProviders.Add(
            new ExcludeBindingMetadataProvider(typeof(Version)));
        options.ModelMetadataDetailsProviders.Add(
            new SuppressChildValidationMetadataProvider(typeof(Guid)));
    });
```

To disable validation on properties of a specified type, add a [SuppressChildValidationMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.suppresschildvalidationmetadataprovider) in `Program.cs`. For example, to disable validation on properties of type `System.Guid`:

C#

Copy

```csharp
builder.Services.AddRazorPages()
    .AddMvcOptions(options =>
    {
        options.ModelMetadataDetailsProviders.Add(
            new ExcludeBindingMetadataProvider(typeof(Version)));
        options.ModelMetadataDetailsProviders.Add(
            new SuppressChildValidationMetadataProvider(typeof(Guid)));
    });
```

[Section titled: Custom model binders](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-model-binders)

## Custom model binders

You can extend model binding by writing a custom model binder and using the `[ModelBinder]` attribute to select it for a given target. Learn more about [custom model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/custom-model-binding?view=aspnetcore-10.0).

[Section titled: Manual model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#manual-model-binding)

## Manual model binding

Model binding can be invoked manually by using the [TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) method. The method is defined on both `ControllerBase` and `PageModel` classes. Method overloads let you specify the prefix and value provider to use. The method returns `false` if model binding fails. Here's an example:

C#

Copy

```csharp
if (await TryUpdateModelAsync(
    newInstructor,
    "Instructor",
    x => x.Name, x => x.HireDate!))
{
    _instructorStore.Add(newInstructor);
    return RedirectToPage("./Index");
}

return Page();
```

[TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) uses value providers to get data from the form body, query string, and route data. `TryUpdateModelAsync` is typically:

- Used with Razor Pages and MVC apps using controllers and views to prevent over-posting.
- Not used with a web API unless consumed from form data, query strings, and route data. Web API endpoints that consume JSON use [Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters) to deserialize the request body into an object.

For more information, see [TryUpdateModelAsync](https://learn.microsoft.com/en-us/aspnet/core/data/ef-rp/crud?view=aspnetcore-10.0#use-the-tryupdatemodelasync-method).

[Section titled: [FromServices] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#fromservices-attribute)

## \[FromServices\] attribute

This attribute's name follows the pattern of model binding attributes that specify a data source. But it's not about binding data from a value provider. It gets an instance of a type from the [dependency injection](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/dependency-injection?view=aspnetcore-10.0) container. Its purpose is to provide an alternative to constructor injection for when you need a service only if a particular method is called.

If an instance of the type isn't registered in the dependency injection container, the app throws an exception when attempting to bind the parameter. To make the parameter optional, use one of the following approaches:

- Make the parameter nullable.
- Set a default value for the parameter.

For nullable parameters, ensure that the parameter isn't `null` before accessing it.

[Section titled: Additional resources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#additional-resources)

## Additional resources

- [View or download sample code](https://github.com/dotnet/AspNetCore.Docs/tree/main/aspnetcore/mvc/models/model-binding/samples) ( [how to download](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/?view=aspnetcore-10.0#how-to-download-a-sample))
- [Model validation in ASP.NET Core MVC](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0)
- [Custom Model Binding in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/custom-model-binding?view=aspnetcore-10.0)

This article explains what model binding is, how it works, and how to customize its behavior.

[Section titled: What is Model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#what-is-model-binding-1)

## What is Model binding

Controllers and Razor pages work with data that comes from HTTP requests. For example, route data may provide a record key, and posted form fields may provide values for the properties of the model. Writing code to retrieve each of these values and convert them from strings to .NET types would be tedious and error-prone. Model binding automates this process. The model binding system:

- Retrieves data from various sources such as route data, form fields, and query strings.
- Provides the data to controllers and Razor pages in method parameters and `public` properties.
- Converts string data to .NET types.
- Updates properties of complex types.

[Section titled: Example](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#example-1)

## Example

Suppose you have the following action method:

C#

Copy

```csharp
[HttpGet("{id}")]
public ActionResult<Pet> GetById(int id, bool dogsOnly)
```

And the app receives a request with this URL:

Copy

```
https://contoso.com/api/pets/2?DogsOnly=true
```

Model binding goes through the following steps after the routing system selects the action method:

- Finds the first parameter of `GetById`, an integer named `id`.
- Looks through the available sources in the HTTP request and finds `id` = "2" in route data.
- Converts the string "2" into integer 2.
- Finds the next parameter of `GetById`, a boolean named `dogsOnly`.
- Looks through the sources and finds "DogsOnly=true" in the query string. Name matching is not case-sensitive.
- Converts the string "true" into boolean `true`.

The framework then calls the `GetById` method, passing in 2 for the `id` parameter, and `true` for the `dogsOnly` parameter.

In the preceding example, the model binding targets are method parameters that are simple types. Targets may also be the properties of a complex type. After each property is successfully bound, [model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0) occurs for that property. The record of what data is bound to the model, and any binding or validation errors, is stored in [ControllerBase.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate) or [PageModel.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate). To find out if this process was successful, the app checks the [ModelState.IsValid](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelstatedictionary.isvalid#microsoft-aspnetcore-mvc-modelbinding-modelstatedictionary-isvalid) flag.

[Section titled: Targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#targets-1)

## Targets

Model binding tries to find values for the following kinds of targets:

- Parameters of the controller action method that a request is routed to.
- Parameters of the Razor Pages handler method that a request is routed to.
- Public (`public`) properties of a controller or `PageModel` class, if specified by attributes.

[Section titled: [BindProperty] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperty-attribute-1)

### \[BindProperty\] attribute

Can be applied to a `public` property of a controller or `PageModel` class to cause model binding to target that property:

C#

Copy

```csharp
public class EditModel : PageModel
{
    [BindProperty]
    public Instructor? Instructor { get; set; }

    // ...
}
```

[Section titled: [BindProperties] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperties-attribute-1)

### \[BindProperties\] attribute

Can be applied to a controller or `PageModel` class to tell model binding to target all `public` properties of the class:

C#

Copy

```csharp
[BindProperties]
public class CreateModel : PageModel
{
    public Instructor? Instructor { get; set; }

    // ...
}
```

[Section titled: Model binding for HTTP GET requests](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#model-binding-for-http-get-requests-1)

### Model binding for HTTP GET requests

By default, properties are not bound for HTTP GET requests. Typically, all you need for a GET request is a record ID parameter. The record ID is used to look up the item in the database. Therefore, there is no need to bind a property that holds an instance of the model. In scenarios where you do want properties bound to data from GET requests, set the `SupportsGet` property to `true`:

C#

Copy

```csharp
[BindProperty(Name = "ai_user", SupportsGet = true)]
public string? ApplicationInsightsCookie { get; set; }
```

[Section titled: Sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#sources-1)

## Sources

By default, model binding gets data in the form of key-value pairs from the following sources in an HTTP request:

1. Form fields
2. The request body (For [controllers that have the \[ApiController\] attribute](https://learn.microsoft.com/en-us/aspnet/core/web-api/?view=aspnetcore-10.0#binding-source-parameter-inference).)
3. Route data
4. Query string parameters
5. Uploaded files

For each target parameter or property, the sources are scanned in the order indicated in the preceding list. There are a few exceptions:

- Route data and query string values are used only for simple types.
- Uploaded files are bound only to target types that implement `IFormFile` or `IEnumerable<IFormFile>`.

If the default source is not correct, use one of the following attributes to specify the source:

- [`[FromQuery]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromqueryattribute) \- Gets values from the query string.
- [`[FromRoute]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromrouteattribute) \- Gets values from route data.
- [`[FromForm]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromformattribute) \- Gets values from posted form fields.
- [`[FromBody]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.frombodyattribute) \- Gets values from the request body.
- [`[FromHeader]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromheaderattribute) \- Gets values from HTTP headers.

These attributes:

- Are added to model properties individually and not to the model class, as in the following example:

C#

Copy




```csharp
public class Instructor
{
      public int Id { get; set; }

      [FromQuery(Name = "Note")]
      public string? NoteFromQueryString { get; set; }

      // ...
}
```

- Optionally accept a model name value in the constructor. This option is provided in case the property name doesn't match the value in the request. For instance, the value in the request might be a header with a hyphen in its name, as in the following example:

C#

Copy




```csharp
public void OnGet([FromHeader(Name = "Accept-Language")] string language)
```


[Section titled: [FromBody] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#frombody-attribute-1)

### \[FromBody\] attribute

Apply the `[FromBody]` attribute to a parameter to populate its properties from the body of an HTTP request. The ASP.NET Core runtime delegates the responsibility of reading the body to an input formatter. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

When `[FromBody]` is applied to a complex type parameter, any binding source attributes applied to its properties are ignored. For example, the following `Create` action specifies that its `pet` parameter is populated from the body:

C#

Copy

```csharp
public ActionResult<Pet> Create([FromBody] Pet pet)
```

The `Pet` class specifies that its `Breed` property is populated from a query string parameter:

C#

Copy

```csharp
public class Pet
{
    public string Name { get; set; } = null!;

    [FromQuery] // Attribute is ignored.
    public string Breed { get; set; } = null!;
}
```

In the preceding example:

- The `[FromQuery]` attribute is ignored.
- The `Breed` property is not populated from a query string parameter.

Input formatters read only the body and don't understand binding source attributes. If a suitable value is found in the body, that value is used to populate the `Breed` property.

Don't apply `[FromBody]` to more than one parameter per action method. Once the request stream is read by an input formatter, it's no longer available to be read again for binding other `[FromBody]` parameters.

[Section titled: Additional sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#additional-sources-1)

### Additional sources

Source data is provided to the model binding system by _value providers_. You can write and register custom value providers that get data for model binding from other sources. For example, you might want data from cookies or session state. To get data from a new source:

- Create a class that implements `IValueProvider`.
- Create a class that implements `IValueProviderFactory`.
- Register the factory class in `Program.cs`.

The sample includes a [value provider](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/6.x/ModelBindingSample/CookieValueProvider.cs) and [factory](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/6.x/ModelBindingSample/CookieValueProviderFactory.cs) example that gets values from cookies. Register custom value provider factories in `Program.cs`:

C#

Copy

```csharp
builder.Services.AddControllers(options =>
{
    options.ValueProviderFactories.Add(new CookieValueProviderFactory());
});
```

The preceding code puts the custom value provider after all built-in value providers. To make it the first in the list, call `Insert(0, new CookieValueProviderFactory())` instead of `Add`.

[Section titled: No source for a model property](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#no-source-for-a-model-property-1)

## No source for a model property

By default, a model state error isn't created if no value is found for a model property. The property is set to null or a default value:

- Nullable simple types are set to `null`.
- Non-nullable value types are set to `default(T)`. For example, a parameter `int id` is set to 0.
- For complex Types, model binding creates an instance by using the default constructor, without setting properties.
- Arrays are set to `Array.Empty<T>()`, except that `byte[]` arrays are set to `null`.

If model state should be invalidated when nothing is found in form fields for a model property, use the [`[BindRequired]`](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute) attribute.

Note that this `[BindRequired]` behavior applies to model binding from posted form data, not to JSON or XML data in a request body. Request body data is handled by [input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

[Section titled: Type conversion errors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#type-conversion-errors-1)

## Type conversion errors

If a source is found but can't be converted into the target type, model state is flagged as invalid. The target parameter or property is set to null or a default value, as noted in the previous section.

In an API controller that has the `[ApiController]` attribute, invalid model state results in an automatic HTTP 400 response.

In a Razor page, redisplay the page with an error message:

C#

Copy

```csharp
public IActionResult OnPost()
{
    if (!ModelState.IsValid)
    {
        return Page();
    }

    // ...

    return RedirectToPage("./Index");
}
```

When the page is redisplayed by the preceding code, the invalid input isn't shown in the form field. This is because the model property has been set to null or a default value. The invalid input does appear in an error message. If you want to redisplay the bad data in the form field, consider making the model property a string and doing the data conversion manually.

The same strategy is recommended if you don't want type conversion errors to result in model state errors. In that case, make the model property a string.

[Section titled: Simple types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simple-types-1)

## Simple types

The simple types that the model binder can convert source strings into include the following:

- [Boolean](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.booleanconverter)
- [Byte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.byteconverter), [SByte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.sbyteconverter)
- [Char](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.charconverter)
- [DateTime](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeconverter)
- [DateTimeOffset](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeoffsetconverter)
- [Decimal](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.decimalconverter)
- [Double](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.doubleconverter)
- [Enum](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.enumconverter)
- [Guid](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.guidconverter)
- [Int16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int16converter), [Int32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int32converter), [Int64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int64converter)
- [Single](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.singleconverter)
- [TimeSpan](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.timespanconverter)
- [UInt16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint16converter), [UInt32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint32converter), [UInt64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint64converter)
- [Uri](https://learn.microsoft.com/en-us/dotnet/api/system.uritypeconverter)
- [Version](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.versionconverter)

[Section titled: Complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#complex-types-1)

## Complex types

A complex type must have a public default constructor and public writable properties to bind. When model binding occurs, the class is instantiated using the public default constructor.

For each property of the complex type, [model binding looks through the sources for the name pattern](https://github.com/dotnet/aspnetcore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/ParameterBinder.cs#L115-L130) _prefix.property\_name_. If nothing is found, it looks for just _property\_name_ without the prefix. The decision to use the prefix isn't made per property. For example, with a query containing `?Instructor.Id=100&Name=foo`, bound to method `OnGet(Instructor instructor)`, the resulting object of type `Instructor` contains:

- `Id` set to `100`.
- `Name` set to `null`. Model binding expects `Instructor.Name` because `Instructor.Id` was used in the preceding query parameter.

Note

Documentation links to .NET reference source usually load the repository's default branch, which represents the current development for the next release of .NET. To select a tag for a specific release, use the **Switch branches or tags** dropdown list.

For binding to a parameter, the prefix is the parameter name. For binding to a `PageModel``public` property, the prefix is the property name. Some attributes have a `Prefix` property that lets you override the default usage of parameter or property name.

For example, suppose the complex type is the following `Instructor` class:

C#

Copy

```csharp
public class Instructor
{
    public int ID { get; set; }
    public string LastName { get; set; }
    public string FirstName { get; set; }
}
```

[Section titled: Prefix = parameter name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--parameter-name-1)

### Prefix = parameter name

If the model to be bound is a parameter named `instructorToUpdate`:

C#

Copy

```csharp
public IActionResult OnPost(int? id, Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `instructorToUpdate.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Prefix = property name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--property-name-1)

### Prefix = property name

If the model to be bound is a property named `Instructor` of the controller or `PageModel` class:

C#

Copy

```csharp
[BindProperty]
public Instructor Instructor { get; set; }
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Custom prefix](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-prefix-1)

### Custom prefix

If the model to be bound is a parameter named `instructorToUpdate` and a `Bind` attribute specifies `Instructor` as the prefix:

C#

Copy

```csharp
public IActionResult OnPost(
    int? id, [Bind(Prefix = "Instructor")] Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Attributes for complex type targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#attributes-for-complex-type-targets-1)

### Attributes for complex type targets

Several built-in attributes are available for controlling model binding of complex types:

- [`[Bind]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.bindattribute)
- [`[BindRequired]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.bindrequiredattribute)
- [`[BindNever]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.bindneverattribute)

Warning

These attributes affect model binding when posted form data is the source of values. They do _**not**_ affect input formatters, which process posted JSON and XML request bodies. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

[Section titled: [Bind] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-attribute-1)

### \[Bind\] attribute

Can be applied to a class or a method parameter. Specifies which properties of a model should be included in model binding. `[Bind]` does _**not**_ affect input formatters.

In the following example, only the specified properties of the `Instructor` model are bound when any handler or action method is called:

C#

Copy

```csharp
[Bind("LastName,FirstMidName,HireDate")]
public class Instructor
```

In the following example, only the specified properties of the `Instructor` model are bound when the `OnPost` method is called:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost(
    [Bind("LastName,FirstMidName,HireDate")] Instructor instructor)
```

The `[Bind]` attribute can be used to protect against overposting in _create_ scenarios. It doesn't work well in edit scenarios because excluded properties are set to null or a default value instead of being left unchanged. For protection against overposting, view models are recommended rather than the `[Bind]` attribute. For more information, see [Protect against overposting](https://learn.microsoft.com/en-us/aspnet/core/data/ef-mvc/crud?view=aspnetcore-10.0#overpost).

[Section titled: [ModelBinder] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#modelbinder-attribute-1)

### \[ModelBinder\] attribute

[ModelBinderAttribute](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinderattribute) can be applied to types, properties, or parameters. It allows specifying the type of model binder used to bind the specific instance or type. For example:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost(
    [ModelBinder(typeof(MyInstructorModelBinder))] Instructor instructor)
```

The `[ModelBinder]` attribute can also be used to change the name of a property or parameter when it's being model bound:

C#

Copy

```csharp
public class Instructor
{
    [ModelBinder(Name = "instructor_id")]
    public string Id { get; set; }

    // ...
}
```

[Section titled: [BindRequired] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute-1)

### \[BindRequired\] attribute

Causes model binding to add a model state error if binding cannot occur for a model's property. Here's an example:

C#

Copy

```csharp
public class InstructorBindRequired
{
    // ...

    [BindRequired]
    public DateTime HireDate { get; set; }
}
```

See also the discussion of the `[Required]` attribute in [Model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0#required-validation-on-the-server).

[Section titled: [BindNever] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindnever-attribute-1)

### \[BindNever\] attribute

Can be applied to a property or a type. Prevents model binding from setting a model's property. When applied to a type, the model binding system excludes all properties the type defines. Here's an example:

C#

Copy

```csharp
public class InstructorBindNever
{
    [BindNever]
    public int Id { get; set; }

    // ...
}
```

[Section titled: Collections](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#collections-1)

## Collections

For targets that are collections of simple types, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the parameter to be bound is an array named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, int[] selectedCourses)
```

- Form or query string data can be in one of the following formats:



Copy




```
selectedCourses=1050&selectedCourses=2000
```




Copy




```
selectedCourses[0]=1050&selectedCourses[1]=2000
```




Copy




```
[0]=1050&[1]=2000
```




Copy




```
selectedCourses[a]=1050&selectedCourses[b]=2000&selectedCourses.index=a&selectedCourses.index=b
```




Copy




```
[a]=1050&[b]=2000&index=a&index=b
```


Avoid binding a parameter or a property named `index` or `Index` if it is adjacent to a collection value. Model binding attempts to use `index` as the index for the collection which might result in incorrect binding. For example, consider the following action:

C#

Copy




```csharp
public IActionResult Post(string index, List<Product> products)
```


In the preceding code, the `index` query string parameter binds to the `index` method parameter and also is used to bind the product collection. Renaming the `index` parameter or using a model binding attribute to configure binding avoids this issue:

C#

Copy




```csharp
public IActionResult Post(string productIndex, List<Product> products)
```

- The following format is supported only in form data:



Copy




```
selectedCourses[]=1050&selectedCourses[]=2000
```

- For all of the preceding example formats, model binding passes an array of two items to the `selectedCourses` parameter:


  - selectedCourses\[0\]=1050
  - selectedCourses\[1\]=2000

Data formats that use subscript numbers (... \[0\] ... \[1\] ...) must ensure that they are numbered sequentially starting at zero. If there are any gaps in subscript numbering, all items after the gap are ignored. For example, if the subscripts are 0 and 2 instead of 0 and 1, the second item is ignored.

[Section titled: Dictionaries](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#dictionaries-1)

## Dictionaries

For `Dictionary` targets, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the target parameter is a `Dictionary<int, string>` named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, Dictionary<int, string> selectedCourses)
```

- The posted form or query string data can look like one of the following examples:



Copy




```
selectedCourses[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
selectedCourses[0].Key=1050&selectedCourses[0].Value=Chemistry&
selectedCourses[1].Key=2000&selectedCourses[1].Value=Economics
```




Copy




```
[0].Key=1050&[0].Value=Chemistry&[1].Key=2000&[1].Value=Economics
```

- For all of the preceding example formats, model binding passes a dictionary of two items to the `selectedCourses` parameter:

  - selectedCourses\["1050"\]="Chemistry"
  - selectedCourses\["2000"\]="Economics"

[Section titled: Constructor binding and record types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#constructor-binding-and-record-types-1)

## Constructor binding and record types

Model binding requires that complex types have a parameterless constructor. Both `System.Text.Json` and `Newtonsoft.Json` based input formatters support deserialization of classes that don't have a parameterless constructor.

Record types are a great way to succinctly represent data over the network. ASP.NET Core supports model binding and validating record types with a single constructor:

C#

Copy

```csharp
public record Person(
    [Required] string Name, [Range(0, 150)] int Age, [BindNever] int Id);

public class PersonController
{
    public IActionResult Index() => View();

    [HttpPost]
    public IActionResult Index(Person person)
    {
        // ...
    }
}
```

`Person/Index.cshtml`:

CSHTML

Copy

```cshtml
@model Person

<label>Name: <input asp-for="Name" /></label>
<br />
<label>Age: <input asp-for="Age" /></label>
```

When validating record types, the runtime searches for binding and validation metadata specifically on parameters rather than on properties.

The framework allows binding to and validating record types:

C#

Copy

```csharp
public record Person([Required] string Name, [Range(0, 100)] int Age);
```

For the preceding to work, the type must:

- Be a record type.
- Have exactly one public constructor.
- Contain parameters that have a property with the same name and type. The names must not differ by case.

[Section titled: POCOs without parameterless constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#pocos-without-parameterless-constructors-1)

### POCOs without parameterless constructors

POCOs that do not have parameterless constructors can't be bound.

The following code results in an exception saying that the type must have a parameterless constructor:

C#

Copy

```csharp
public class Person(string Name)

public record Person([Required] string Name, [Range(0, 100)] int Age)
{
    public Person(string Name) : this (Name, 0);
}
```

[Section titled: Record types with manually authored constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-with-manually-authored-constructors-1)

### Record types with manually authored constructors

Record types with manually authored constructors that look like primary constructors work

C#

Copy

```csharp
public record Person
{
    public Person([Required] string Name, [Range(0, 100)] int Age)
        => (this.Name, this.Age) = (Name, Age);

    public string Name { get; set; }
    public int Age { get; set; }
}
```

[Section titled: Record types, validation and binding metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-validation-and-binding-metadata-1)

### Record types, validation and binding metadata

For record types, validation and binding metadata on parameters is used. Any metadata on properties is ignored

C#

Copy

```csharp
public record Person (string Name, int Age)
{
   [BindProperty(Name = "SomeName")] // This does not get used
   [Required] // This does not get used
   public string Name { get; init; }
}
```

[Section titled: Validation and metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#validation-and-metadata-1)

### Validation and metadata

Validation uses metadata on the parameter but uses the property to read the value. In the ordinary case with primary constructors, the two would be identical. However, there are ways to defeat it:

C#

Copy

```csharp
public record Person([Required] string Name)
{
    private readonly string _name;

    // The following property is never null.
    // However this object could have been constructed as "new Person(null)".
    public string Name { get; init => _name = value ?? string.Empty; }
}
```

[Section titled: TryUpdateModel does not update parameters on a record type](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#tryupdatemodel-does-not-update-parameters-on-a-record-type-1)

### TryUpdateModel does not update parameters on a record type

C#

Copy

```csharp
public record Person(string Name)
{
    public int Age { get; set; }
}

var person = new Person("initial-name");
TryUpdateModel(person, ...);
```

In this case, MVC will not attempt to bind `Name` again. However, `Age` is allowed to be updated

[Section titled: Globalization behavior of model binding route data and query strings](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#globalization-behavior-of-model-binding-route-data-and-query-strings-1)

## Globalization behavior of model binding route data and query strings

The ASP.NET Core route value provider and query string value provider:

- Treat values as invariant culture.
- Expect that URLs are culture-invariant.

In contrast, values coming from form data undergo a culture-sensitive conversion. This is by design so that URLs are shareable across locales.

To make the ASP.NET Core route value provider and query string value provider undergo a culture-sensitive conversion:

- Inherit from [IValueProviderFactory](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.ivalueproviderfactory)
- Copy the code from [QueryStringValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs) or [RouteValueValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/RouteValueProviderFactory.cs)
- Replace the [culture value](https://github.com/dotnet/AspNetCore/blob/e625fe29b049c60242e8048b4ea743cca65aa7b5/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs#L30) passed to the value provider constructor with [CultureInfo.CurrentCulture](https://learn.microsoft.com/en-us/dotnet/api/system.globalization.cultureinfo.currentculture#system-globalization-cultureinfo-currentculture)
- Replace the default value provider factory in MVC options with your new one:

C#

Copy

```csharp
public class CultureQueryStringValueProviderFactory : IValueProviderFactory
{
    public Task CreateValueProviderAsync(ValueProviderFactoryContext context)
    {
        _ = context ?? throw new ArgumentNullException(nameof(context));

        var query = context.ActionContext.HttpContext.Request.Query;
        if (query?.Count > 0)
        {
            context.ValueProviders.Add(
                new QueryStringValueProvider(
                    BindingSource.Query,
                    query,
                    CultureInfo.CurrentCulture));
        }

        return Task.CompletedTask;
    }
}
```

C#

Copy

```csharp
builder.Services.AddControllers(options =>
{
    var index = options.ValueProviderFactories.IndexOf(
        options.ValueProviderFactories.OfType<QueryStringValueProviderFactory>()
            .Single());

    options.ValueProviderFactories[index] =
        new CultureQueryStringValueProviderFactory();
});
```

[Section titled: Special data types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#special-data-types-1)

## Special data types

There are some special data types that model binding can handle.

[Section titled: IFormFile and IFormFileCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#iformfile-and-iformfilecollection-1)

### IFormFile and IFormFileCollection

An uploaded file included in the HTTP request. Also supported is `IEnumerable<IFormFile>` for multiple files.

[Section titled: CancellationToken](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#cancellationtoken-1)

### CancellationToken

Actions can optionally bind a `CancellationToken` as a parameter. This binds [RequestAborted](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.http.httpcontext.requestaborted#microsoft-aspnetcore-http-httpcontext-requestaborted) that signals when the connection underlying the HTTP request is aborted. Actions can use this parameter to cancel long running async operations that are executed as part of the controller actions.

[Section titled: FormCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#formcollection-1)

### FormCollection

Used to retrieve all the values from posted form data.

[Section titled: Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters-1)

## Input formatters

Data in the request body can be in JSON, XML, or some other format. To parse this data, model binding uses an _input formatter_ that is configured to handle a particular content type. By default, ASP.NET Core includes JSON based input formatters for handling JSON data. You can add other formatters for other content types.

ASP.NET Core selects input formatters based on the [Consumes](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.consumesattribute) attribute. If no attribute is present, it uses the [Content-Type header](https://www.w3.org/Protocols/rfc1341/4_Content-Type.html).

To use the built-in XML input formatters:

- In `Program.cs`, call [AddXmlSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmlserializerformatters) or [AddXmlDataContractSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmldatacontractserializerformatters).

C#

Copy




```csharp
builder.Services.AddControllers()
      .AddXmlSerializerFormatters();
```

- Apply the `Consumes` attribute to controller classes or action methods that should expect XML in the request body.

C#

Copy




```csharp
[HttpPost]
[Consumes("application/xml")]
public ActionResult<Pet> Create(Pet pet)
```


For more information, see [Introducing XML Serialization](https://learn.microsoft.com/en-us/dotnet/standard/serialization/introducing-xml-serialization).


[Section titled: Customize model binding with input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#customize-model-binding-with-input-formatters-1)

### Customize model binding with input formatters

An input formatter takes full responsibility for reading data from the request body. To customize this process, configure the APIs used by the input formatter. This section describes how to customize the `System.Text.Json`-based input formatter to understand a custom type named `ObjectId`.

Consider the following model, which contains a custom `ObjectId` property:

C#

Copy

```csharp
public class InstructorObjectId
{
    [Required]
    public ObjectId ObjectId { get; set; } = null!;
}
```

To customize the model binding process when using `System.Text.Json`, create a class derived from [JsonConverter<T>](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverter-1):

C#

Copy

```csharp
internal class ObjectIdConverter : JsonConverter<ObjectId>
{
    public override ObjectId Read(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => new(JsonSerializer.Deserialize<int>(ref reader, options));

    public override void Write(
        Utf8JsonWriter writer, ObjectId value, JsonSerializerOptions options)
        => writer.WriteNumberValue(value.Id);
}
```

To use a custom converter, apply the [JsonConverterAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverterattribute) attribute to the type. In the following example, the `ObjectId` type is configured with `ObjectIdConverter` as its custom converter:

C#

Copy

```csharp
[JsonConverter(typeof(ObjectIdConverter))]
public record ObjectId(int Id);
```

For more information, see [How to write custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json-converters-how-to).

[Section titled: Exclude specified types from model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#exclude-specified-types-from-model-binding-1)

## Exclude specified types from model binding

The model binding and validation systems' behavior is driven by [ModelMetadata](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelmetadata). You can customize `ModelMetadata` by adding a details provider to [MvcOptions.ModelMetadataDetailsProviders](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.mvcoptions.modelmetadatadetailsproviders#microsoft-aspnetcore-mvc-mvcoptions-modelmetadatadetailsproviders). Built-in details providers are available for disabling model binding or validation for specified types.

To disable model binding on all models of a specified type, add an [ExcludeBindingMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.metadata.excludebindingmetadataprovider) in `Program.cs`. For example, to disable model binding on all models of type `System.Version`:

C#

Copy

```csharp
builder.Services.AddRazorPages()
    .AddMvcOptions(options =>
    {
        options.ModelMetadataDetailsProviders.Add(
            new ExcludeBindingMetadataProvider(typeof(Version)));
        options.ModelMetadataDetailsProviders.Add(
            new SuppressChildValidationMetadataProvider(typeof(Guid)));
    });
```

To disable validation on properties of a specified type, add a [SuppressChildValidationMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.suppresschildvalidationmetadataprovider) in `Program.cs`. For example, to disable validation on properties of type `System.Guid`:

C#

Copy

```csharp
builder.Services.AddRazorPages()
    .AddMvcOptions(options =>
    {
        options.ModelMetadataDetailsProviders.Add(
            new ExcludeBindingMetadataProvider(typeof(Version)));
        options.ModelMetadataDetailsProviders.Add(
            new SuppressChildValidationMetadataProvider(typeof(Guid)));
    });
```

[Section titled: Custom model binders](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-model-binders-1)

## Custom model binders

You can extend model binding by writing a custom model binder and using the `[ModelBinder]` attribute to select it for a given target. Learn more about [custom model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/custom-model-binding?view=aspnetcore-10.0).

[Section titled: Manual model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#manual-model-binding-1)

## Manual model binding

Model binding can be invoked manually by using the [TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) method. The method is defined on both `ControllerBase` and `PageModel` classes. Method overloads let you specify the prefix and value provider to use. The method returns `false` if model binding fails. Here's an example:

C#

Copy

```csharp
if (await TryUpdateModelAsync(
    newInstructor,
    "Instructor",
    x => x.Name, x => x.HireDate!))
{
    _instructorStore.Add(newInstructor);
    return RedirectToPage("./Index");
}

return Page();
```

[TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) uses value providers to get data from the form body, query string, and route data. `TryUpdateModelAsync` is typically:

- Used with Razor Pages and MVC apps using controllers and views to prevent over-posting.
- Not used with a web API unless consumed from form data, query strings, and route data. Web API endpoints that consume JSON use [Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters) to deserialize the request body into an object.

For more information, see [TryUpdateModelAsync](https://learn.microsoft.com/en-us/aspnet/core/data/ef-rp/crud?view=aspnetcore-10.0#use-the-tryupdatemodelasync-method).

[Section titled: [FromServices] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#fromservices-attribute-1)

## \[FromServices\] attribute

This attribute's name follows the pattern of model binding attributes that specify a data source. But it's not about binding data from a value provider. It gets an instance of a type from the [dependency injection](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/dependency-injection?view=aspnetcore-10.0) container. Its purpose is to provide an alternative to constructor injection for when you need a service only if a particular method is called.

If an instance of the type isn't registered in the dependency injection container, the app throws an exception when attempting to bind the parameter. To make the parameter optional, use one of the following approaches:

- Make the parameter nullable.
- Set a default value for the parameter.

For nullable parameters, ensure that the parameter isn't `null` before accessing it.

[Section titled: Additional resources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#additional-resources-1)

## Additional resources

- [View or download sample code](https://github.com/dotnet/AspNetCore.Docs/tree/main/aspnetcore/mvc/models/model-binding/samples) ( [how to download](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/?view=aspnetcore-10.0#how-to-download-a-sample))
- [Model validation in ASP.NET Core MVC](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0)
- [Custom Model Binding in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/custom-model-binding?view=aspnetcore-10.0)

This article explains what model binding is, how it works, and how to customize its behavior.

[View or download sample code](https://github.com/dotnet/AspNetCore.Docs/tree/main/aspnetcore/mvc/models/model-binding/samples) ( [how to download](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/?view=aspnetcore-10.0#how-to-download-a-sample)).

[Section titled: What is Model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#what-is-model-binding-2)

## What is Model binding

Controllers and Razor pages work with data that comes from HTTP requests. For example, route data may provide a record key, and posted form fields may provide values for the properties of the model. Writing code to retrieve each of these values and convert them from strings to .NET types would be tedious and error-prone. Model binding automates this process. The model binding system:

- Retrieves data from various sources such as route data, form fields, and query strings.
- Provides the data to controllers and Razor pages in method parameters and `public` properties.
- Converts string data to .NET types.
- Updates properties of complex types.

[Section titled: Example](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#example-2)

## Example

Suppose you have the following action method:

C#

Copy

```csharp
[HttpGet("{id}")]
public ActionResult<Pet> GetById(int id, bool dogsOnly)
```

And the app receives a request with this URL:

Copy

```
http://contoso.com/api/pets/2?DogsOnly=true
```

Model binding goes through the following steps after the routing system selects the action method:

- Finds the first parameter of `GetById`, an integer named `id`.
- Looks through the available sources in the HTTP request and finds `id` = "2" in route data.
- Converts the string "2" into integer 2.
- Finds the next parameter of `GetById`, a boolean named `dogsOnly`.
- Looks through the sources and finds "DogsOnly=true" in the query string. Name matching is not case-sensitive.
- Converts the string "true" into boolean `true`.

The framework then calls the `GetById` method, passing in 2 for the `id` parameter, and `true` for the `dogsOnly` parameter.

In the preceding example, the model binding targets are method parameters that are simple types. Targets may also be the properties of a complex type. After each property is successfully bound, [model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0) occurs for that property. The record of what data is bound to the model, and any binding or validation errors, is stored in [ControllerBase.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate) or [PageModel.ModelState](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.modelstate#microsoft-aspnetcore-mvc-controllerbase-modelstate). To find out if this process was successful, the app checks the [ModelState.IsValid](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelstatedictionary.isvalid#microsoft-aspnetcore-mvc-modelbinding-modelstatedictionary-isvalid) flag.

[Section titled: Targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#targets-2)

## Targets

Model binding tries to find values for the following kinds of targets:

- Parameters of the controller action method that a request is routed to.
- Parameters of the Razor Pages handler method that a request is routed to.
- Public (`public`) properties of a controller or `PageModel` class, if specified by attributes.

[Section titled: [BindProperty] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperty-attribute-2)

### \[BindProperty\] attribute

Can be applied to a `public` property of a controller or `PageModel` class to cause model binding to target that property:

C#

Copy

```csharp
public class EditModel : InstructorsPageModel
{
    [BindProperty]
    public Instructor Instructor { get; set; }
```

[Section titled: [BindProperties] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindproperties-attribute-2)

### \[BindProperties\] attribute

Available in ASP.NET Core 2.1 or later. Can be applied to a controller or `PageModel` class to tell model binding to target all `public` properties of the class:

C#

Copy

```csharp
[BindProperties(SupportsGet = true)]
public class CreateModel : InstructorsPageModel
{
    public Instructor Instructor { get; set; }
```

[Section titled: Model binding for HTTP GET requests](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#model-binding-for-http-get-requests-2)

### Model binding for HTTP GET requests

By default, properties are not bound for HTTP GET requests. Typically, all you need for a GET request is a record ID parameter. The record ID is used to look up the item in the database. Therefore, there is no need to bind a property that holds an instance of the model. In scenarios where you do want properties bound to data from GET requests, set the `SupportsGet` property to `true`:

C#

Copy

```csharp
[BindProperty(Name = "ai_user", SupportsGet = true)]
public string ApplicationInsightsCookie { get; set; }
```

[Section titled: Sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#sources-2)

## Sources

By default, model binding gets data in the form of key-value pairs from the following sources in an HTTP request:

1. Form fields
2. The request body (For [controllers that have the \[ApiController\] attribute](https://learn.microsoft.com/en-us/aspnet/core/web-api/?view=aspnetcore-10.0#binding-source-parameter-inference).)
3. Route data
4. Query string parameters
5. Uploaded files

For each target parameter or property, the sources are scanned in the order indicated in the preceding list. There are a few exceptions:

- Route data and query string values are used only for simple types.
- Uploaded files are bound only to target types that implement `IFormFile` or `IEnumerable<IFormFile>`.

If the default source is not correct, use one of the following attributes to specify the source:

- [`[FromQuery]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromqueryattribute) \- Gets values from the query string.
- [`[FromRoute]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromrouteattribute) \- Gets values from route data.
- [`[FromForm]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromformattribute) \- Gets values from posted form fields.
- [`[FromBody]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.frombodyattribute) \- Gets values from the request body.
- [`[FromHeader]`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.fromheaderattribute) \- Gets values from HTTP headers.

These attributes:

- Are added to model properties individually (not to the model class), as in the following example:

C#

Copy




```csharp
public class Instructor
{
      public int ID { get; set; }

      [FromQuery(Name = "Note")]
      public string NoteFromQueryString { get; set; }
```

- Optionally accept a model name value in the constructor. This option is provided in case the property name doesn't match the value in the request. For instance, the value in the request might be a header with a hyphen in its name, as in the following example:

C#

Copy




```csharp
public void OnGet([FromHeader(Name = "Accept-Language")] string language)
```


[Section titled: [FromBody] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#frombody-attribute-2)

### \[FromBody\] attribute

Apply the `[FromBody]` attribute to a parameter to populate its properties from the body of an HTTP request. The ASP.NET Core runtime delegates the responsibility of reading the body to an input formatter. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters-1).

When `[FromBody]` is applied to a complex type parameter, any binding source attributes applied to its properties are ignored. For example, the following `Create` action specifies that its `pet` parameter is populated from the body:

C#

Copy

```csharp
public ActionResult<Pet> Create([FromBody] Pet pet)
```

The `Pet` class specifies that its `Breed` property is populated from a query string parameter:

C#

Copy

```csharp
public class Pet
{
    public string Name { get; set; }

    [FromQuery] // Attribute is ignored.
    public string Breed { get; set; }
}
```

In the preceding example:

- The `[FromQuery]` attribute is ignored.
- The `Breed` property is not populated from a query string parameter.

Input formatters read only the body and don't understand binding source attributes. If a suitable value is found in the body, that value is used to populate the `Breed` property.

Don't apply `[FromBody]` to more than one parameter per action method. Once the request stream is read by an input formatter, it's no longer available to be read again for binding other `[FromBody]` parameters.

[Section titled: Additional sources](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#additional-sources-2)

### Additional sources

Source data is provided to the model binding system by _value providers_. You can write and register custom value providers that get data for model binding from other sources. For example, you might want data from cookies or session state. To get data from a new source:

- Create a class that implements `IValueProvider`.
- Create a class that implements `IValueProviderFactory`.
- Register the factory class in `Startup.ConfigureServices`.

The sample app includes a [value provider](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/3.x/ModelBindingSample/CookieValueProvider.cs) and [factory](https://github.com/dotnet/AspNetCore.Docs/blob/main/aspnetcore/mvc/models/model-binding/samples/3.x/ModelBindingSample/CookieValueProviderFactory.cs) example that gets values from cookies. Here's the registration code in `Startup.ConfigureServices`:

C#

Copy

```csharp
services.AddRazorPages()
    .AddMvcOptions(options =>
{
    options.ValueProviderFactories.Add(new CookieValueProviderFactory());
    options.ModelMetadataDetailsProviders.Add(
        new ExcludeBindingMetadataProvider(typeof(System.Version)));
    options.ModelMetadataDetailsProviders.Add(
        new SuppressChildValidationMetadataProvider(typeof(System.Guid)));
})
.AddXmlSerializerFormatters();
```

The code shown puts the custom value provider after all the built-in value providers. To make it the first in the list, call `Insert(0, new CookieValueProviderFactory())` instead of `Add`.

[Section titled: No source for a model property](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#no-source-for-a-model-property-2)

## No source for a model property

By default, a model state error isn't created if no value is found for a model property. The property is set to null or a default value:

- Nullable simple types are set to `null`.
- Non-nullable value types are set to `default(T)`. For example, a parameter `int id` is set to 0.
- For complex Types, model binding creates an instance by using the default constructor, without setting properties.
- Arrays are set to `Array.Empty<T>()`, except that `byte[]` arrays are set to `null`.

If model state should be invalidated when nothing is found in form fields for a model property, use the [`[BindRequired]`](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute) attribute.

Note that this `[BindRequired]` behavior applies to model binding from posted form data, not to JSON or XML data in a request body. Request body data is handled by [input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters).

[Section titled: Type conversion errors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#type-conversion-errors-2)

## Type conversion errors

If a source is found but can't be converted into the target type, model state is flagged as invalid. The target parameter or property is set to null or a default value, as noted in the previous section.

In an API controller that has the `[ApiController]` attribute, invalid model state results in an automatic HTTP 400 response.

In a Razor page, redisplay the page with an error message:

C#

Copy

```csharp
public IActionResult OnPost()
{
    if (!ModelState.IsValid)
    {
        return Page();
    }

    _instructorsInMemoryStore.Add(Instructor);
    return RedirectToPage("./Index");
}
```

Client-side validation catches most bad data that would otherwise be submitted to a Razor Pages form. This validation makes it hard to trigger the preceding highlighted code. The sample app includes a **Submit with Invalid Date** button that puts bad data in the **Hire Date** field and submits the form. This button shows how the code for redisplaying the page works when data conversion errors occur.

When the page is redisplayed by the preceding code, the invalid input is not shown in the form field. This is because the model property has been set to null or a default value. The invalid input does appear in an error message. But if you want to redisplay the bad data in the form field, consider making the model property a string and doing the data conversion manually.

The same strategy is recommended if you don't want type conversion errors to result in model state errors. In that case, make the model property a string.

[Section titled: Simple types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#simple-types-2)

## Simple types

The simple types that the model binder can convert source strings into include the following:

- [Boolean](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.booleanconverter)
- [Byte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.byteconverter), [SByte](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.sbyteconverter)
- [Char](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.charconverter)
- [DateTime](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeconverter)
- [DateTimeOffset](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.datetimeoffsetconverter)
- [Decimal](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.decimalconverter)
- [Double](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.doubleconverter)
- [Enum](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.enumconverter)
- [Guid](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.guidconverter)
- [Int16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int16converter), [Int32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int32converter), [Int64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.int64converter)
- [Single](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.singleconverter)
- [TimeSpan](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.timespanconverter)
- [UInt16](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint16converter), [UInt32](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint32converter), [UInt64](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.uint64converter)
- [Uri](https://learn.microsoft.com/en-us/dotnet/api/system.uritypeconverter)
- [Version](https://learn.microsoft.com/en-us/dotnet/api/system.componentmodel.versionconverter)

[Section titled: Complex types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#complex-types-2)

## Complex types

A complex type must have a public default constructor and public writable properties to bind. When model binding occurs, the class is instantiated using the public default constructor.

For each property of the complex type, model binding looks through the sources for the name pattern _prefix.property\_name_. If nothing is found, it looks for just _property\_name_ without the prefix.

For binding to a parameter, the prefix is the parameter name. For binding to a `PageModel``public` property, the prefix is the property name. Some attributes have a `Prefix` property that lets you override the default usage of parameter or property name.

For example, suppose the complex type is the following `Instructor` class:

C#

Copy

```csharp
public class Instructor
{
    public int ID { get; set; }
    public string LastName { get; set; }
    public string FirstName { get; set; }
}
```

[Section titled: Prefix = parameter name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--parameter-name-2)

### Prefix = parameter name

If the model to be bound is a parameter named `instructorToUpdate`:

C#

Copy

```csharp
public IActionResult OnPost(int? id, Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `instructorToUpdate.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Prefix = property name](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#prefix--property-name-2)

### Prefix = property name

If the model to be bound is a property named `Instructor` of the controller or `PageModel` class:

C#

Copy

```csharp
[BindProperty]
public Instructor Instructor { get; set; }
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Custom prefix](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-prefix-2)

### Custom prefix

If the model to be bound is a parameter named `instructorToUpdate` and a `Bind` attribute specifies `Instructor` as the prefix:

C#

Copy

```csharp
public IActionResult OnPost(
    int? id, [Bind(Prefix = "Instructor")] Instructor instructorToUpdate)
```

Model binding starts by looking through the sources for the key `Instructor.ID`. If that isn't found, it looks for `ID` without a prefix.

[Section titled: Attributes for complex type targets](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#attributes-for-complex-type-targets-2)

### Attributes for complex type targets

Several built-in attributes are available for controlling model binding of complex types:

- `[Bind]`
- `[BindRequired]`
- `[BindNever]`

Warning

These attributes affect model binding when posted form data is the source of values. They do _**not**_ affect input formatters, which process posted JSON and XML request bodies. Input formatters are explained [later in this article](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters-1).

[Section titled: [Bind] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bind-attribute-2)

### \[Bind\] attribute

Can be applied to a class or a method parameter. Specifies which properties of a model should be included in model binding. `[Bind]` does _**not**_ affect input formatters.

In the following example, only the specified properties of the `Instructor` model are bound when any handler or action method is called:

C#

Copy

```csharp
[Bind("LastName,FirstMidName,HireDate")]
public class Instructor
```

In the following example, only the specified properties of the `Instructor` model are bound when the `OnPost` method is called:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost([Bind("LastName,FirstMidName,HireDate")] Instructor instructor)
```

The `[Bind]` attribute can be used to protect against overposting in _create_ scenarios. It doesn't work well in edit scenarios because excluded properties are set to null or a default value instead of being left unchanged. For protection against overposting, view models are recommended rather than the `[Bind]` attribute. For more information, see [Protect against overposting](https://learn.microsoft.com/en-us/aspnet/core/data/ef-mvc/crud?view=aspnetcore-10.0#overpost).

[Section titled: [ModelBinder] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#modelbinder-attribute-2)

### \[ModelBinder\] attribute

[ModelBinderAttribute](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinderattribute) can be applied to types, properties, or parameters. It allows specifying the type of model binder used to bind the specific instance or type. For example:

C#

Copy

```csharp
[HttpPost]
public IActionResult OnPost([ModelBinder(typeof(MyInstructorModelBinder))] Instructor instructor)
```

The `[ModelBinder]` attribute can also be used to change the name of a property or parameter when it's being model bound:

C#

Copy

```csharp
public class Instructor
{
    [ModelBinder(Name = "instructor_id")]
    public string Id { get; set; }

    public string Name { get; set; }
}
```

[Section titled: [BindRequired] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindrequired-attribute-2)

### \[BindRequired\] attribute

Can only be applied to model properties, not to method parameters. Causes model binding to add a model state error if binding cannot occur for a model's property. Here's an example:

C#

Copy

```csharp
public class InstructorWithCollection
{
    public int ID { get; set; }

    [DataType(DataType.Date)]
    [DisplayFormat(DataFormatString = "{0:yyyy-MM-dd}", ApplyFormatInEditMode = true)]
    [Display(Name = "Hire Date")]
    [BindRequired]
    public DateTime HireDate { get; set; }
```

See also the discussion of the `[Required]` attribute in [Model validation](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/validation?view=aspnetcore-10.0#required-validation-on-the-server).

[Section titled: [BindNever] attribute](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#bindnever-attribute-2)

### \[BindNever\] attribute

Can only be applied to model properties, not to method parameters. Prevents model binding from setting a model's property. Here's an example:

C#

Copy

```csharp
public class InstructorWithDictionary
{
    [BindNever]
    public int ID { get; set; }
```

[Section titled: Collections](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#collections-2)

## Collections

For targets that are collections of simple types, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the parameter to be bound is an array named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, int[] selectedCourses)
```

- Form or query string data can be in one of the following formats:



Copy




```
selectedCourses=1050&selectedCourses=2000
```




Copy




```
selectedCourses[0]=1050&selectedCourses[1]=2000
```




Copy




```
[0]=1050&[1]=2000
```




Copy




```
selectedCourses[a]=1050&selectedCourses[b]=2000&selectedCourses.index=a&selectedCourses.index=b
```




Copy




```
[a]=1050&[b]=2000&index=a&index=b
```


Avoid binding a parameter or a property named `index` or `Index` if it is adjacent to a collection value. Model binding attempts to use `index` as the index for the collection which might result in incorrect binding. For example, consider the following action:

C#

Copy




```csharp
public IActionResult Post(string index, List<Product> products)
```


In the preceding code, the `index` query string parameter binds to the `index` method parameter and also is used to bind the product collection. Renaming the `index` parameter or using a model binding attribute to configure binding avoids this issue:

C#

Copy




```csharp
public IActionResult Post(string productIndex, List<Product> products)
```

- The following format is supported only in form data:



Copy




```
selectedCourses[]=1050&selectedCourses[]=2000
```

- For all of the preceding example formats, model binding passes an array of two items to the `selectedCourses` parameter:


  - selectedCourses\[0\]=1050
  - selectedCourses\[1\]=2000

Data formats that use subscript numbers (... \[0\] ... \[1\] ...) must ensure that they are numbered sequentially starting at zero. If there are any gaps in subscript numbering, all items after the gap are ignored. For example, if the subscripts are 0 and 2 instead of 0 and 1, the second item is ignored.

[Section titled: Dictionaries](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#dictionaries-2)

## Dictionaries

For `Dictionary` targets, model binding looks for matches to _parameter\_name_ or _property\_name_. If no match is found, it looks for one of the supported formats without the prefix. For example:

- Suppose the target parameter is a `Dictionary<int, string>` named `selectedCourses`:

C#

Copy




```csharp
public IActionResult OnPost(int? id, Dictionary<int, string> selectedCourses)
```

- The posted form or query string data can look like one of the following examples:



Copy




```
selectedCourses[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
[1050]=Chemistry&selectedCourses[2000]=Economics
```




Copy




```
selectedCourses[0].Key=1050&selectedCourses[0].Value=Chemistry&
selectedCourses[1].Key=2000&selectedCourses[1].Value=Economics
```




Copy




```
[0].Key=1050&[0].Value=Chemistry&[1].Key=2000&[1].Value=Economics
```

- For all of the preceding example formats, model binding passes a dictionary of two items to the `selectedCourses` parameter:

  - selectedCourses\["1050"\]="Chemistry"
  - selectedCourses\["2000"\]="Economics"

[Section titled: Constructor binding and record types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#constructor-binding-and-record-types-2)

## Constructor binding and record types

Model binding requires that complex types have a parameterless constructor. Both `System.Text.Json` and `Newtonsoft.Json` based input formatters support deserialization of classes that don't have a parameterless constructor.

C# 9 introduces record types, which are a great way to succinctly represent data over the network. ASP.NET Core adds support for model binding and validating record types with a single constructor:

C#

Copy

```csharp
public record Person([Required] string Name, [Range(0, 150)] int Age, [BindNever] int Id);

public class PersonController
{
   public IActionResult Index() => View();

   [HttpPost]
   public IActionResult Index(Person person)
   {
       ...
   }
}
```

`Person/Index.cshtml`:

CSHTML

Copy

```cshtml
@model Person

<label>Name: <input asp-for="Name" /></label>
...
<label>Age: <input asp-for="Age" /></label>
```

When validating record types, the runtime searches for binding and validation metadata specifically on parameters rather than on properties.

The framework allows binding to and validating record types:

C#

Copy

```csharp
public record Person([Required] string Name, [Range(0, 100)] int Age);
```

For the preceding to work, the type must:

- Be a record type.
- Have exactly one public constructor.
- Contain parameters that have a property with the same name and type. The names must not differ by case.

[Section titled: POCOs without parameterless constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#pocos-without-parameterless-constructors-2)

### POCOs without parameterless constructors

POCOs that do not have parameterless constructors can't be bound.

The following code results in an exception saying that the type must have a parameterless constructor:

C#

Copy

```csharp
public class Person(string Name)

public record Person([Required] string Name, [Range(0, 100)] int Age)
{
   public Person(string Name) : this (Name, 0);
}
```

[Section titled: Record types with manually authored constructors](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-with-manually-authored-constructors-2)

### Record types with manually authored constructors

Record types with manually authored constructors that look like primary constructors work

C#

Copy

```csharp
public record Person
{
   public Person([Required] string Name, [Range(0, 100)] int Age) => (this.Name, this.Age) = (Name, Age);

   public string Name { get; set; }
   public int Age { get; set; }
}
```

[Section titled: Record types, validation and binding metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#record-types-validation-and-binding-metadata-2)

### Record types, validation and binding metadata

For record types, validation and binding metadata on parameters is used. Any metadata on properties is ignored

C#

Copy

```csharp
public record Person (string Name, int Age)
{
   [BindProperty(Name = "SomeName")] // This does not get used
   [Required] // This does not get used
   public string Name { get; init; }
}
```

[Section titled: Validation and metadata](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#validation-and-metadata-2)

### Validation and metadata

Validation uses metadata on the parameter but uses the property to read the value. In the ordinary case with primary constructors, the two would be identical. However, there are ways to defeat it:

C#

Copy

```csharp
public record Person([Required] string Name)
{
   private readonly string _name;
   public Name { get; init => _name = value ?? string.Empty; } // Now this property is never null. However this object could have been constructed as `new Person(null);`
}
```

[Section titled: TryUpdateModel does not update parameters on a record type](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#tryupdatemodel-does-not-update-parameters-on-a-record-type-2)

### TryUpdateModel does not update parameters on a record type

C#

Copy

```csharp
public record Person(string Name)
{
   public int Age { get; set; }
}

var person = new Person("initial-name");
TryUpdateModel(person, ...);
```

In this case, MVC will not attempt to bind `Name` again. However, `Age` is allowed to be updated

[Section titled: Globalization behavior of model binding route data and query strings](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#globalization-behavior-of-model-binding-route-data-and-query-strings-2)

## Globalization behavior of model binding route data and query strings

The ASP.NET Core route value provider and query string value provider:

- Treat values as invariant culture.
- Expect that URLs are culture-invariant.

In contrast, values coming from form data undergo a culture-sensitive conversion. This is by design so that URLs are shareable across locales.

To make the ASP.NET Core route value provider and query string value provider undergo a culture-sensitive conversion:

- Inherit from [IValueProviderFactory](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.ivalueproviderfactory)
- Copy the code from [QueryStringValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs) or [RouteValueValueProviderFactory](https://github.com/dotnet/AspNetCore/blob/main/src/Mvc/Mvc.Core/src/ModelBinding/RouteValueProviderFactory.cs)
- Replace the [culture value](https://github.com/dotnet/AspNetCore/blob/e625fe29b049c60242e8048b4ea743cca65aa7b5/src/Mvc/Mvc.Core/src/ModelBinding/QueryStringValueProviderFactory.cs#L30) passed to the value provider constructor with [CultureInfo.CurrentCulture](https://learn.microsoft.com/en-us/dotnet/api/system.globalization.cultureinfo.currentculture#system-globalization-cultureinfo-currentculture)
- Replace the default value provider factory in MVC options with your new one:

C#

Copy

```csharp
public void ConfigureServices(IServiceCollection services)
{
    services.AddControllersWithViews(options =>
    {
        var index = options.ValueProviderFactories.IndexOf(
            options.ValueProviderFactories.OfType<QueryStringValueProviderFactory>().Single());
        options.ValueProviderFactories[index] = new CulturedQueryStringValueProviderFactory();
    });
}
```

C#

Copy

```csharp
public class CulturedQueryStringValueProviderFactory : IValueProviderFactory
{
    public Task CreateValueProviderAsync(ValueProviderFactoryContext context)
    {
        if (context == null)
        {
            throw new ArgumentNullException(nameof(context));
        }

        var query = context.ActionContext.HttpContext.Request.Query;
        if (query != null && query.Count > 0)
        {
            var valueProvider = new QueryStringValueProvider(
                BindingSource.Query,
                query,
                CultureInfo.CurrentCulture);

            context.ValueProviders.Add(valueProvider);
        }

        return Task.CompletedTask;
    }
}
```

[Section titled: Special data types](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#special-data-types-2)

## Special data types

There are some special data types that model binding can handle.

[Section titled: IFormFile and IFormFileCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#iformfile-and-iformfilecollection-2)

### IFormFile and IFormFileCollection

An uploaded file included in the HTTP request. Also supported is `IEnumerable<IFormFile>` for multiple files.

[Section titled: CancellationToken](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#cancellationtoken-2)

### CancellationToken

Actions can optionally bind a `CancellationToken` as a parameter. This binds [RequestAborted](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.http.httpcontext.requestaborted#microsoft-aspnetcore-http-httpcontext-requestaborted) that signals when the connection underlying the HTTP request is aborted. Actions can use this parameter to cancel long running async operations that are executed as part of the controller actions.

[Section titled: FormCollection](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#formcollection-2)

### FormCollection

Used to retrieve all the values from posted form data.

[Section titled: Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters-2)

## Input formatters

Data in the request body can be in JSON, XML, or some other format. To parse this data, model binding uses an _input formatter_ that is configured to handle a particular content type. By default, ASP.NET Core includes JSON based input formatters for handling JSON data. You can add other formatters for other content types.

ASP.NET Core selects input formatters based on the [Consumes](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.consumesattribute) attribute. If no attribute is present, it uses the [Content-Type header](https://www.w3.org/Protocols/rfc1341/4_Content-Type.html).

To use the built-in XML input formatters:

- Install the `Microsoft.AspNetCore.Mvc.Formatters.Xml` NuGet package.

- In `Startup.ConfigureServices`, call [AddXmlSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmlserializerformatters) or [AddXmlDataContractSerializerFormatters](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.dependencyinjection.mvcxmlmvccorebuilderextensions.addxmldatacontractserializerformatters).

C#

Copy




```csharp
services.AddRazorPages()
      .AddMvcOptions(options =>
{
      options.ValueProviderFactories.Add(new CookieValueProviderFactory());
      options.ModelMetadataDetailsProviders.Add(
          new ExcludeBindingMetadataProvider(typeof(System.Version)));
      options.ModelMetadataDetailsProviders.Add(
          new SuppressChildValidationMetadataProvider(typeof(System.Guid)));
})
.AddXmlSerializerFormatters();
```

- Apply the `Consumes` attribute to controller classes or action methods that should expect XML in the request body.

C#

Copy




```csharp
[HttpPost]
[Consumes("application/xml")]
public ActionResult<Pet> Create(Pet pet)
```


For more information, see [Introducing XML Serialization](https://learn.microsoft.com/en-us/dotnet/standard/serialization/introducing-xml-serialization).


[Section titled: Customize model binding with input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#customize-model-binding-with-input-formatters-2)

### Customize model binding with input formatters

An input formatter takes full responsibility for reading data from the request body. To customize this process, configure the APIs used by the input formatter. This section describes how to customize the `System.Text.Json`-based input formatter to understand a custom type named `ObjectId`.

Consider the following model, which contains a custom `ObjectId` property named `Id`:

C#

Copy

```csharp
public class ModelWithObjectId
{
    public ObjectId Id { get; set; }
}
```

To customize the model binding process when using `System.Text.Json`, create a class derived from [JsonConverter<T>](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverter-1):

C#

Copy

```csharp
internal class ObjectIdConverter : JsonConverter<ObjectId>
{
    public override ObjectId Read(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return new ObjectId(JsonSerializer.Deserialize<int>(ref reader, options));
    }

    public override void Write(
        Utf8JsonWriter writer, ObjectId value, JsonSerializerOptions options)
    {
        writer.WriteNumberValue(value.Id);
    }
}
```

To use a custom converter, apply the [JsonConverterAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.text.json.serialization.jsonconverterattribute) attribute to the type. In the following example, the `ObjectId` type is configured with `ObjectIdConverter` as its custom converter:

C#

Copy

```csharp
[JsonConverter(typeof(ObjectIdConverter))]
public struct ObjectId
{
    public ObjectId(int id) =>
        Id = id;

    public int Id { get; }
}
```

For more information, see [How to write custom converters](https://learn.microsoft.com/en-us/dotnet/standard/serialization/system-text-json-converters-how-to).

[Section titled: Exclude specified types from model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#exclude-specified-types-from-model-binding-2)

## Exclude specified types from model binding

The model binding and validation systems' behavior is driven by [ModelMetadata](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.modelmetadata). You can customize `ModelMetadata` by adding a details provider to [MvcOptions.ModelMetadataDetailsProviders](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.mvcoptions.modelmetadatadetailsproviders#microsoft-aspnetcore-mvc-mvcoptions-modelmetadatadetailsproviders). Built-in details providers are available for disabling model binding or validation for specified types.

To disable model binding on all models of a specified type, add an [ExcludeBindingMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.metadata.excludebindingmetadataprovider) in `Startup.ConfigureServices`. For example, to disable model binding on all models of type `System.Version`:

C#

Copy

```csharp
services.AddRazorPages()
    .AddMvcOptions(options =>
{
    options.ValueProviderFactories.Add(new CookieValueProviderFactory());
    options.ModelMetadataDetailsProviders.Add(
        new ExcludeBindingMetadataProvider(typeof(System.Version)));
    options.ModelMetadataDetailsProviders.Add(
        new SuppressChildValidationMetadataProvider(typeof(System.Guid)));
})
.AddXmlSerializerFormatters();
```

To disable validation on properties of a specified type, add a [SuppressChildValidationMetadataProvider](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.modelbinding.suppresschildvalidationmetadataprovider) in `Startup.ConfigureServices`. For example, to disable validation on properties of type `System.Guid`:

C#

Copy

```csharp
services.AddRazorPages()
    .AddMvcOptions(options =>
{
    options.ValueProviderFactories.Add(new CookieValueProviderFactory());
    options.ModelMetadataDetailsProviders.Add(
        new ExcludeBindingMetadataProvider(typeof(System.Version)));
    options.ModelMetadataDetailsProviders.Add(
        new SuppressChildValidationMetadataProvider(typeof(System.Guid)));
})
.AddXmlSerializerFormatters();
```

[Section titled: Custom model binders](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#custom-model-binders-2)

## Custom model binders

You can extend model binding by writing a custom model binder and using the `[ModelBinder]` attribute to select it for a given target. Learn more about [custom model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/advanced/custom-model-binding?view=aspnetcore-10.0).

[Section titled: Manual model binding](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#manual-model-binding-2)

## Manual model binding

Model binding can be invoked manually by using the [TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) method. The method is defined on both `ControllerBase` and `PageModel` classes. Method overloads let you specify the prefix and value provider to use. The method returns `false` if model binding fails. Here's an example:

C#

Copy

```csharp
if (await TryUpdateModelAsync<InstructorWithCollection>(
    newInstructor,
    "Instructor",
    i => i.FirstMidName, i => i.LastName, i => i.HireDate))
{
    _instructorsInMemoryStore.Add(newInstructor);
    return RedirectToPage("./Index");
}
PopulateAssignedCourseData(newInstructor);
return Page();
```

[TryUpdateModelAsync](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.mvc.controllerbase.tryupdatemodelasync) uses value providers to get data from the form body, query string, and route data. `TryUpdateModelAsync` is typically:

- Used with Razor Pages and MVC apps using controllers and views to prevent over-posting.
- Not used with a web API unless consumed from form data, query strings, and route data. Web API endpoints that consume JSON use [Input formatters](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-10.0#input-formatters) to deserialize the request body into an object.

