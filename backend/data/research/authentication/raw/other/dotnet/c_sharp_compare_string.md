Best Practices for Comparing Strings in .NET - .NET \| Microsoft Learn

Ask LearnAsk LearnLanguage

- csharp
- vb

Reading modeTable of contentsRead in EnglishAddAdd to Plans[Edit](https://github.com/dotnet/docs/blob/main/docs/standard/base-types/best-practices-strings.md)

---

Copy MarkdownPrint

---

Note

Access to this page requires authorization. You can try signing in or changing directories.

Access to this page requires authorization. You can try changing directories.

# Best practices for comparing strings in .NET

Feedback

Summarize this article for me

## In this article

.NET provides extensive support for developing localized and globalized applications, and makes it easy to apply the conventions of either the current culture or a specific culture when performing common operations such as sorting and displaying strings. But sorting or comparing strings isn't always a culture-sensitive operation. For example, strings that are used internally by an application typically should be handled identically across all cultures. When culturally independent string data, such as XML tags, HTML tags, user names, file paths, and the names of system objects, are interpreted as if they were culture-sensitive, application code can be subject to subtle bugs, poor performance, and, in some cases, security issues.

This article examines the string sorting, comparison, and casing methods in .NET, presents recommendations for selecting an appropriate string-handling method, and provides additional information about string-handling methods.

## Recommendations for string usage

When you develop with .NET, follow these recommendations when you compare strings.

Tip

Various string-related methods perform comparison. Examples include [String.Equals](/en-us/dotnet/api/system.string.equals), [String.Compare](/en-us/dotnet/api/system.string.compare), [String.IndexOf](/en-us/dotnet/api/system.string.indexof), and [String.StartsWith](/en-us/dotnet/api/system.string.startswith).

- Use overloads that explicitly specify the string comparison rules for string operations. Typically, this involves calling a method overload that has a parameter of type [StringComparison](/en-us/dotnet/api/system.stringcomparison).
- Use [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) or [StringComparison.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) for comparisons as your safe default for culture-agnostic string matching.
- Use comparisons with [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) or [StringComparison.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) for better performance.
- Use string operations that are based on [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture) when you display output to the user.
- Use the non-linguistic [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) or [StringComparison.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) values instead of string operations based on [CultureInfo.InvariantCulture](/en-us/dotnet/api/system.globalization.cultureinfo.invariantculture) when the comparison is linguistically irrelevant (symbolic, for example).
- Use the [String.ToUpperInvariant](/en-us/dotnet/api/system.string.toupperinvariant) method instead of the [String.ToLowerInvariant](/en-us/dotnet/api/system.string.tolowerinvariant) method when you normalize strings for comparison.
- Use an overload of the [String.Equals](/en-us/dotnet/api/system.string.equals) method to test whether two strings are equal.
- Use the [String.Compare](/en-us/dotnet/api/system.string.compare) and [String.CompareTo](/en-us/dotnet/api/system.string.compareto) methods to sort strings, not to check for equality.
- Use culture-sensitive formatting to display non-string data, such as numbers and dates, in a user interface. Use formatting with the [invariant culture](/en-us/dotnet/api/system.globalization.cultureinfo.invariantculture#system-globalization-cultureinfo-invariantculture) to persist non-string data in string form.

Avoid the following practices when you compare strings:

- Don't use overloads that don't explicitly or implicitly specify the string comparison rules for string operations.
- Don't use string operations based on [StringComparison.InvariantCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantculture) in most cases. One of the few exceptions is when you're persisting linguistically meaningful but culturally agnostic data.
- Don't use an overload of the [String.Compare](/en-us/dotnet/api/system.string.compare) or [CompareTo](/en-us/dotnet/api/system.string.compareto) method and test for a return value of zero to determine whether two strings are equal.

Tip

The [CA1307](../../fundamentals/code-analysis/quality-rules/ca1307), [CA1309](../../fundamentals/code-analysis/quality-rules/ca1309), and [CA1310](../../fundamentals/code-analysis/quality-rules/ca1310) code analysis rules help identify call sites where a linguistic comparer is used unintentionally. To enable them and surface violations as build errors, set the following properties in your project file:

```
<PropertyGroup>
  <AnalysisMode>All</AnalysisMode>
  <WarningsAsErrors>$(WarningsAsErrors);CA1307;CA1309;CA1310</WarningsAsErrors>
</PropertyGroup>

```

## Specify string comparisons explicitly

Most of the string manipulation methods in .NET are overloaded. Typically, one or more overloads accept default settings, whereas others accept no defaults and instead define the precise way in which strings are to be compared or manipulated. Most of the methods that don't rely on defaults include a parameter of type [StringComparison](/en-us/dotnet/api/system.stringcomparison), which is an enumeration that explicitly specifies rules for string comparison by culture and case. The following table describes the [StringComparison](/en-us/dotnet/api/system.stringcomparison) enumeration members.



| `StringComparison` member | Description |
| --- | --- |
| [CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture) | Performs a case-sensitive comparison using the current culture. |
| [CurrentCultureIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentcultureignorecase) | Performs a case-insensitive comparison using the current culture. |
| [InvariantCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantculture) | Performs a case-sensitive comparison using the invariant culture. |
| [InvariantCultureIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantcultureignorecase) | Performs a case-insensitive comparison using the invariant culture. |
| [Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) | Performs an ordinal comparison. |
| [OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) | Performs a case-insensitive ordinal comparison. |

For example, the [IndexOf](/en-us/dotnet/api/system.string.indexof) method, which returns the index of a substring in a [String](/en-us/dotnet/api/system.string) object that matches either a character or a string, has nine overloads:

- [IndexOf(Char)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-char)), [IndexOf(Char, Int32)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-char-system-int32)), and [IndexOf(Char, Int32, Int32)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-char-system-int32-system-int32)), which by default performs an ordinal (case-sensitive and culture-insensitive) search for a character in the string.
- [IndexOf(String)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-string)), [IndexOf(String, Int32)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-string-system-int32)), and [IndexOf(String, Int32, Int32)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-string-system-int32-system-int32)), which by default performs a case-sensitive and culture-sensitive search for a substring in the string.
- [IndexOf(String, StringComparison)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-string-system-stringcomparison)), [IndexOf(String, Int32, StringComparison)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-string-system-int32-system-stringcomparison)), and [IndexOf(String, Int32, Int32, StringComparison)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-string-system-int32-system-int32-system-stringcomparison)), which include a parameter of type [StringComparison](/en-us/dotnet/api/system.stringcomparison) that allows the form of the comparison to be specified.

We recommend that you select an overload that doesn't use default values, for the following reasons:

- Some overloads with default parameters (those that search for a 
- [Char](/en-us/dotnet/api/system.char)
-  in the string instance) perform an ordinal comparison, whereas others (those that search for a string in the string instance) are culture-sensitive. It's difficult to remember which method uses which default value, and easy to confuse the
-  overloads.
- The intent of the code that relies on default values for method calls isn't clear. In the following example, which relies on defaults, it's difficult to know whether the developer actually intended an ordinal or a linguistic comparison of two strings, or whether a case difference between 
- `url.Scheme`
-  and "https" might cause the test for equality to return 
- `false`
- .

```
Uri url = new("https://learn.microsoft.com/");

// Incorrect
if (string.Equals(url.Scheme, "https"))
{
      // ...Code to handle HTTPS protocol.
}

```

```
Dim url As New Uri("https://learn.microsoft.com/")

' Incorrect
If String.Equals(url.Scheme, "https") Then
      ' ...Code to handle HTTPS protocol.
End If

```

In general, we recommend that you call a method that doesn't rely on defaults, because it makes the intent of the code unambiguous. This, in turn, makes the code more readable and easier to debug and maintain. The following example addresses the questions raised about the previous example. It makes it clear that ordinal comparison is used and that differences in case are ignored.

```
Uri url = new("https://learn.microsoft.com/");

// Correct
if (string.Equals(url.Scheme, "https", StringComparison.OrdinalIgnoreCase))
{
    // ...Code to handle HTTPS protocol.
}

```

```
Dim url As New Uri("https://learn.microsoft.com/")

' Incorrect
If String.Equals(url.Scheme, "https", StringComparison.OrdinalIgnoreCase) Then
    ' ...Code to handle HTTPS protocol.
End If

```

## The details of string comparison

String comparison is the heart of many string-related operations, particularly sorting and testing for equality. Strings sort in a determined order: If "my" appears before "string" in a sorted list of strings, "my" must compare less than or equal to "string". Additionally, comparison implicitly defines equality. The comparison operation returns zero for strings it deems equal. A good interpretation is that neither string is less than the other. Most meaningful operations involving strings include one or both of these procedures: comparing with another string, and executing a well-defined sort operation.

Note

You can download the [Sorting Weight Tables](https://www.microsoft.com/download/details.aspx?id=10921), a set of text files that contain information on the character weights used in sorting and comparison operations for Windows operating systems, and the [Default Unicode Collation Element Table](https://www.unicode.org/Public/UCA/latest/allkeys.txt), the latest version of the sort weight table for Linux and macOS. The specific version of the sort weight table on Linux and macOS depends on the version of the [International Components for Unicode](https://icu.unicode.org/) libraries installed on the system. For information on ICU versions and the Unicode versions that they implement, see [Downloading ICU](https://icu.unicode.org/download).

However, evaluating two strings for equality or sort order doesn't yield a single, correct result; the outcome depends on the criteria used to compare the strings. In particular, string comparisons that are ordinal or that are based on the casing and sorting conventions of the current culture or the [invariant culture](/en-us/dotnet/api/system.globalization.cultureinfo.invariantculture#system-globalization-cultureinfo-invariantculture) (a locale-agnostic culture based on the English language) may produce different results.

In addition, string comparisons using different versions of .NET or using .NET on different operating systems or operating system versions may return different results. .NET uses the [International Components for Unicode (ICU)](https://icu.unicode.org/) library for linguistic string comparisons on all supported platforms. For more information, see [Strings and the Unicode Standard](/en-us/dotnet/api/system.string#Unicode) and [.NET globalization and ICU](../../core/extensions/globalization-icu).

### String comparisons that use the current culture

One criterion involves using the conventions of the current culture when comparing strings. Comparisons that are based on the current culture use the thread's current culture or locale. If the culture isn't set by the user, it defaults to the operating system's setting. You should always use comparisons that are based on the current culture when data is linguistically relevant, and when it reflects culture-sensitive user interaction.

However, comparison and casing behavior in .NET changes when the culture changes. This happens when an application executes on a computer that has a different culture than the computer on which the application was developed, or when the executing thread changes its culture. This behavior is intentional, but it remains non-obvious to many developers. The following example illustrates differences in sort order between the U.S. English ("en-US") and Swedish ("sv-SE") cultures. Note that the words "ångström", "Windows", and "Visual Studio" appear in different positions in the sorted string arrays.

```
using System.Globalization;

// Words to sort
string[] values= { "able", "ångström", "apple", "Æble",
                    "Windows", "Visual Studio" };

// Current culture
Array.Sort(values);
DisplayArray(values);

// Change culture to Swedish (Sweden)
string originalCulture = CultureInfo.CurrentCulture.Name;
Thread.CurrentThread.CurrentCulture = new CultureInfo("sv-SE");
Array.Sort(values);
DisplayArray(values);

// Restore the original culture
Thread.CurrentThread.CurrentCulture = new CultureInfo(originalCulture);

static void DisplayArray(string[] values)
{
    Console.WriteLine($"Sorting using the {CultureInfo.CurrentCulture.Name} culture:");

    foreach (string value in values)
        Console.WriteLine($"   {value}");

    Console.WriteLine();
}

// The example displays the following output:
//     Sorting using the en-US culture:
//        able
//        Æble
//        ångström
//        apple
//        Visual Studio
//        Windows
//
//     Sorting using the sv-SE culture:
//        able
//        apple
//        Visual Studio
//        Windows
//        ångström
//        Æble

```

```
Imports System.Globalization
Imports System.Threading

Module Program
    Sub Main()
        ' Words to sort
        Dim values As String() = {"able", "ångström", "apple", "Æble",
                                  "Windows", "Visual Studio"}

        ' Current culture
        Array.Sort(values)
        DisplayArray(values)

        ' Change culture to Swedish (Sweden)
        Dim originalCulture As String = CultureInfo.CurrentCulture.Name
        Thread.CurrentThread.CurrentCulture = New CultureInfo("sv-SE")
        Array.Sort(values)
        DisplayArray(values)

        ' Restore the original culture
        Thread.CurrentThread.CurrentCulture = New CultureInfo(originalCulture)
    End Sub

    Sub DisplayArray(values As String())
        Console.WriteLine($"Sorting using the {CultureInfo.CurrentCulture.Name} culture:")

        For Each value As String In values
            Console.WriteLine($"   {value}")
        Next

        Console.WriteLine()
    End Sub
End Module

' The example displays the following output:
'     Sorting using the en-US culture:
'        able
'        Æble
'        ångström
'        apple
'        Visual Studio
'        Windows
'
'     Sorting using the sv-SE culture:
'        able
'        apple
'        Visual Studio
'        Windows
'        ångström
'        Æble

```

Case-insensitive comparisons that use the current culture are the same as culture-sensitive comparisons, except that they ignore case as dictated by the thread's current culture. This behavior may manifest itself in sort orders as well.

Comparisons that use current culture semantics are the default for the following methods:

- [String.Compare](/en-us/dotnet/api/system.string.compare) overloads that don't include a [StringComparison](/en-us/dotnet/api/system.stringcomparison) parameter.
- [String.CompareTo](/en-us/dotnet/api/system.string.compareto) overloads.
- The default [String.StartsWith(String)](/en-us/dotnet/api/system.string.startswith#system-string-startswith(system-string)) method, and the [String.StartsWith(String, Boolean, CultureInfo)](/en-us/dotnet/api/system.string.startswith#system-string-startswith(system-string-system-boolean-system-globalization-cultureinfo)) method with a `null` [CultureInfo](/en-us/dotnet/api/system.globalization.cultureinfo) parameter.
- The default [String.EndsWith(String)](/en-us/dotnet/api/system.string.endswith#system-string-endswith(system-string)) method, and the [String.EndsWith(String, Boolean, CultureInfo)](/en-us/dotnet/api/system.string.endswith#system-string-endswith(system-string-system-boolean-system-globalization-cultureinfo)) method with a `null` [CultureInfo](/en-us/dotnet/api/system.globalization.cultureinfo) parameter.
- [String.IndexOf](/en-us/dotnet/api/system.string.indexof) overloads that accept a [String](/en-us/dotnet/api/system.string) as a search parameter and that don't have a [StringComparison](/en-us/dotnet/api/system.stringcomparison) parameter.
- [String.LastIndexOf](/en-us/dotnet/api/system.string.lastindexof) overloads that accept a [String](/en-us/dotnet/api/system.string) as a search parameter and that don't have a [StringComparison](/en-us/dotnet/api/system.stringcomparison) parameter.

In any case, we recommend that you call an overload that has a [StringComparison](/en-us/dotnet/api/system.stringcomparison) parameter to make the intent of the method call clear.

Subtle and not so subtle bugs can emerge when non-linguistic string data is interpreted linguistically, or when string data from a particular culture is interpreted using the conventions of another culture. The canonical example is the Turkish-I problem.

For nearly all Latin alphabets, including U.S. English, the character "i" (\\u0069) is the lowercase version of the character "I" (\\u0049). This casing rule quickly becomes the default for someone programming in such a culture. However, the Turkish ("tr-TR") alphabet includes an "I with a dot" character "İ" (\\u0130), which is the capital version of "i". Turkish also includes a lowercase "i without a dot" character, "ı" (\\u0131), which capitalizes to "I". This behavior occurs in the Azerbaijani ("az") culture as well.

Therefore, assumptions made about capitalizing "i" or lowercasing "I" aren't valid among all cultures. If you use the default overloads for string comparison routines, they will be subject to variance between cultures. If the data to be compared is non-linguistic, using the default overloads can produce undesirable results, as the following attempt to perform a case-insensitive comparison of the strings "bill" and "BILL" illustrates.

```
using System.Globalization;

string name = "Bill";

Thread.CurrentThread.CurrentCulture = new CultureInfo("en-US");
Console.WriteLine($"Culture = {Thread.CurrentThread.CurrentCulture.DisplayName}");
Console.WriteLine($"   Is 'Bill' the same as 'BILL'? {name.Equals("BILL", StringComparison.OrdinalIgnoreCase)}");
Console.WriteLine($"   Does 'Bill' start with 'BILL'? {name.StartsWith("BILL", true, null)}");
Console.WriteLine();

Thread.CurrentThread.CurrentCulture = new CultureInfo("tr-TR");
Console.WriteLine($"Culture = {Thread.CurrentThread.CurrentCulture.DisplayName}");
Console.WriteLine($"   Is 'Bill' the same as 'BILL'? {name.Equals("BILL", StringComparison.OrdinalIgnoreCase)}");
Console.WriteLine($"   Does 'Bill' start with 'BILL'? {name.StartsWith("BILL", true, null)}");

//' The example displays the following output:
//'
//'     Culture = English (United States)
//'        Is 'Bill' the same as 'BILL'? True
//'        Does 'Bill' start with 'BILL'? True
//'
//'     Culture = Turkish (Türkiye)
//'        Is 'Bill' the same as 'BILL'? True
//'        Does 'Bill' start with 'BILL'? False

```

```
Imports System.Globalization
Imports System.Threading

Module Program
    Sub Main()
        Dim name As String = "Bill"

        Thread.CurrentThread.CurrentCulture = New CultureInfo("en-US")
        Console.WriteLine($"Culture = {Thread.CurrentThread.CurrentCulture.DisplayName}")
        Console.WriteLine($"   Is 'Bill' the same as 'BILL'? {name.Equals("BILL", StringComparison.OrdinalIgnoreCase)}")
        Console.WriteLine($"   Does 'Bill' start with 'BILL'? {name.StartsWith("BILL", True, Nothing)}")
        Console.WriteLine()

        Thread.CurrentThread.CurrentCulture = New CultureInfo("tr-TR")
        Console.WriteLine($"Culture = {Thread.CurrentThread.CurrentCulture.DisplayName}")
        Console.WriteLine($"   Is 'Bill' the same as 'BILL'? {name.Equals("BILL", StringComparison.OrdinalIgnoreCase)}")
        Console.WriteLine($"   Does 'Bill' start with 'BILL'? {name.StartsWith("BILL", True, Nothing)}")
    End Sub

End Module

' The example displays the following output:
'
'     Culture = English (United States)
'        Is 'Bill' the same as 'BILL'? True
'        Does 'Bill' start with 'BILL'? True
'
'     Culture = Turkish (Türkiye)
'        Is 'Bill' the same as 'BILL'? True
'        Does 'Bill' start with 'BILL'? False

```

This comparison could cause significant problems if the culture is inadvertently used in security-sensitive settings, as in the following example. A method call such as `IsFileURI("file:")` returns `true` if the current culture is U.S. English, but `false` if the current culture is Turkish. Thus, on Turkish systems, someone could circumvent security measures that block access to case-insensitive URIs that begin with "FILE:".

```
public static bool IsFileURI(string path) =>
    path.StartsWith("FILE:", true, null);

```

```
Public Shared Function IsFileURI(path As String) As Boolean
    Return path.StartsWith("FILE:", True, Nothing)
End Function

```

In this case, because "file:" is meant to be interpreted as a non-linguistic, culture-insensitive identifier, the code should instead be written as shown in the following example:

```
public static bool IsFileURI(string path) =>
    path.StartsWith("FILE:", StringComparison.OrdinalIgnoreCase);

```

```
Public Shared Function IsFileURI(path As String) As Boolean
    Return path.StartsWith("FILE:", StringComparison.OrdinalIgnoreCase)
End Function

```

### Ordinal string operations

Specifying the [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) or [StringComparison.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) value in a method call signifies a non-linguistic comparison in which the features of natural languages are ignored. Methods that are invoked with these [StringComparison](/en-us/dotnet/api/system.stringcomparison) values base string operation decisions on simple byte comparisons instead of casing or equivalence tables that are parameterized by culture. In most cases, this approach best fits the intended interpretation of strings while making code faster and more reliable.

Ordinal comparisons are string comparisons in which each byte of each string is compared without linguistic interpretation; for example, "windows" doesn't match "Windows". This is essentially a call to the C runtime `strcmp` function. Use this comparison when the context dictates that strings should be matched exactly or demands conservative matching policy. Additionally, ordinal comparison is the fastest comparison operation because it applies no linguistic rules when determining a result.

An `OrdinalIgnoreCase` comparer still operates on a char-by-char basis, but it eliminates case differences while performing the operation. Under an `OrdinalIgnoreCase` comparer, the char pairs `'d'` and `'D'` compare as equal, as do the char pairs `'á'` and `'Á'`. But the unaccented char `'a'` compares as not equal to the accented char `'á'`.

Some examples of this are provided in the following table:



| String 1 | String 2 | `Ordinal` comparison | `OrdinalIgnoreCase` comparison |
| --- | --- | --- | --- |
| `"dog"` | `"dog"` | equal | equal |
| `"dog"` | `"Dog"` | not equal | equal |
| `"resume"` | `"résumé"` | not equal | not equal |

Unicode also allows strings to have several different in-memory representations. For example, an e-acute (é) can be represented in two possible ways:

- A single literal `'é'` character (also written as `'\u00E9'`).
- A literal unaccented `'e'` character followed by a combining accent modifier character `'\u0301'`.

This means that the following four strings all display as `"résumé"`, even though their constituent pieces are different. The strings use a combination of literal `'é'` characters or literal unaccented `'e'` characters plus the combining accent modifier `'\u0301'`.

- `"r\u00E9sum\u00E9"`
- `"r\u00E9sume\u0301"`
- `"re\u0301sum\u00E9"`
- `"re\u0301sume\u0301"`

Under an ordinal comparer, none of these strings compare as equal to each other. This is because they all contain different underlying char sequences, even though when they're rendered to the screen, they all look the same.

When performing a `string.IndexOf(..., StringComparison.Ordinal)` operation, the runtime looks for an exact substring match. The results are as follows.

```
Console.WriteLine("resume".IndexOf('e', StringComparison.Ordinal)); // "resume": prints '1'
Console.WriteLine("r\u00E9sum\u00E9".IndexOf('e', StringComparison.Ordinal)); // "résumé": prints '-1'
Console.WriteLine("r\u00E9sume\u0301".IndexOf('e', StringComparison.Ordinal)); // "résumé": prints '5'
Console.WriteLine("re\u0301sum\u00E9".IndexOf('e', StringComparison.Ordinal)); // "résumé": prints '1'
Console.WriteLine("re\u0301sume\u0301".IndexOf('e', StringComparison.Ordinal)); // "résumé": prints '1'
Console.WriteLine("resume".IndexOf('e', StringComparison.OrdinalIgnoreCase)); // "resume": prints '1'
Console.WriteLine("r\u00E9sum\u00E9".IndexOf('e', StringComparison.OrdinalIgnoreCase)); // "résumé": prints '-1'
Console.WriteLine("r\u00E9sume\u0301".IndexOf('e', StringComparison.OrdinalIgnoreCase)); // "résumé": prints '5'
Console.WriteLine("re\u0301sum\u00E9".IndexOf('e', StringComparison.OrdinalIgnoreCase)); // "résumé": prints '1'
Console.WriteLine("re\u0301sume\u0301".IndexOf('e', StringComparison.OrdinalIgnoreCase)); // "résumé": prints '1'

```

```
Sub IndexOfExample()
    Console.WriteLine("resume".IndexOf("e"c, StringComparison.Ordinal)) ' "resume": prints '1'
    Console.WriteLine(("r" & ChrW(&HE9) & "sum" & ChrW(&HE9)).IndexOf("e"c, StringComparison.Ordinal)) ' "résumé": prints '-1'
    Console.WriteLine(("r" & ChrW(&HE9) & "sume" & ChrW(&H301)).IndexOf("e"c, StringComparison.Ordinal)) ' "résumé": prints '5'
    Console.WriteLine(("re" & ChrW(&H301) & "sum" & ChrW(&HE9)).IndexOf("e"c, StringComparison.Ordinal)) ' "résumé": prints '1'
    Console.WriteLine(("re" & ChrW(&H301) & "sume" & ChrW(&H301)).IndexOf("e"c, StringComparison.Ordinal)) ' "résumé": prints '1'
    Console.WriteLine("resume".IndexOf("e"c, StringComparison.OrdinalIgnoreCase)) ' "resume": prints '1'
    Console.WriteLine(("r" & ChrW(&HE9) & "sum" & ChrW(&HE9)).IndexOf("e"c, StringComparison.OrdinalIgnoreCase)) ' "résumé": prints '-1'
    Console.WriteLine(("r" & ChrW(&HE9) & "sume" & ChrW(&H301)).IndexOf("e"c, StringComparison.OrdinalIgnoreCase)) ' "résumé": prints '5'
    Console.WriteLine(("re" & ChrW(&H301) & "sum" & ChrW(&HE9)).IndexOf("e"c, StringComparison.OrdinalIgnoreCase)) ' "résumé": prints '1'
    Console.WriteLine(("re" & ChrW(&H301) & "sume" & ChrW(&H301)).IndexOf("e"c, StringComparison.OrdinalIgnoreCase)) ' "résumé": prints '1'
End Sub

```

Ordinal search and comparison routines are never affected by the current thread's culture setting.

Strings in .NET can contain embedded null characters (and other non-printing characters). One of the clearest differences between ordinal and culture-sensitive comparison (including comparisons that use the invariant culture) concerns the handling of embedded null characters in a string. These characters are ignored when you use the [String.Compare](/en-us/dotnet/api/system.string.compare) and [String.Equals](/en-us/dotnet/api/system.string.equals) methods to perform culture-sensitive comparisons (including comparisons that use the invariant culture). As a result, strings that contain embedded null characters can be considered equal to strings that don't. Embedded non-printing characters might be skipped for the purpose of string comparison methods, such as [String.StartsWith](/en-us/dotnet/api/system.string.startswith).

Important

Although string comparison methods disregard embedded null characters, string search methods such as [String.Contains](/en-us/dotnet/api/system.string.contains), [String.EndsWith](/en-us/dotnet/api/system.string.endswith), [String.IndexOf](/en-us/dotnet/api/system.string.indexof), [String.LastIndexOf](/en-us/dotnet/api/system.string.lastindexof), and [String.StartsWith](/en-us/dotnet/api/system.string.startswith) do not.

The following example performs a culture-sensitive comparison of the string "Aa" with a similar string that contains several embedded null characters between "A" and "a", and shows how the two strings are considered equal:

```
string str1 = "Aa";
string str2 = "A" + new string('\u0000', 3) + "a";

Thread.CurrentThread.CurrentCulture = System.Globalization.CultureInfo.GetCultureInfo("en-us");

Console.WriteLine($"Comparing '{str1}' ({ShowBytes(str1)}) and '{str2}' ({ShowBytes(str2)}):");
Console.WriteLine("   With String.Compare:");
Console.WriteLine($"      Current Culture: {string.Compare(str1, str2, StringComparison.CurrentCulture)}");
Console.WriteLine($"      Invariant Culture: {string.Compare(str1, str2, StringComparison.InvariantCulture)}");
Console.WriteLine("   With String.Equals:");
Console.WriteLine($"      Current Culture: {string.Equals(str1, str2, StringComparison.CurrentCulture)}");
Console.WriteLine($"      Invariant Culture: {string.Equals(str1, str2, StringComparison.InvariantCulture)}");

string ShowBytes(string value)
{
   string hexString = string.Empty;
   for (int index = 0; index < value.Length; index++)
   {
      string result = Convert.ToInt32(value[index]).ToString("X4");
      result = string.Concat(" ", result.Substring(0,2), " ", result.Substring(2, 2));
      hexString += result;
   }
   return hexString.Trim();
}

// The example displays the following output:
//     Comparing 'Aa' (00 41 00 61) and 'Aa' (00 41 00 00 00 00 00 00 00 61):
//        With String.Compare:
//           Current Culture: 0
//           Invariant Culture: 0
//        With String.Equals:
//           Current Culture: True
//           Invariant Culture: True

```

```

Module Program
    Sub Main()
        Dim str1 As String = "Aa"
        Dim str2 As String = "A" & New String(Convert.ToChar(0), 3) & "a"

        Console.WriteLine($"Comparing '{str1}' ({ShowBytes(str1)}) and '{str2}' ({ShowBytes(str2)}):")
        Console.WriteLine("   With String.Compare:")
        Console.WriteLine($"      Current Culture: {String.Compare(str1, str2, StringComparison.CurrentCulture)}")
        Console.WriteLine($"      Invariant Culture: {String.Compare(str1, str2, StringComparison.InvariantCulture)}")
        Console.WriteLine("   With String.Equals:")
        Console.WriteLine($"      Current Culture: {String.Equals(str1, str2, StringComparison.CurrentCulture)}")
        Console.WriteLine($"      Invariant Culture: {String.Equals(str1, str2, StringComparison.InvariantCulture)}")
    End Sub

    Function ShowBytes(str As String) As String
        Dim hexString As String = String.Empty

        For ctr As Integer = 0 To str.Length - 1
            Dim result As String = Convert.ToInt32(str.Chars(ctr)).ToString("X4")
            result = String.Concat(" ", result.Substring(0, 2), " ", result.Substring(2, 2))
            hexString &= result
        Next

        Return hexString.Trim()
    End Function

    ' The example displays the following output:
    '     Comparing 'Aa' (00 41 00 61) and 'Aa' (00 41 00 00 00 00 00 00 00 61):
    '        With String.Compare:
    '           Current Culture: 0
    '           Invariant Culture: 0
    '        With String.Equals:
    '           Current Culture: True
    '           Invariant Culture: True
End Module

```

However, the strings aren't considered equal when you use ordinal comparison, as the following example shows:

```
string str1 = "Aa";
string str2 = "A" + new String('\u0000', 3) + "a";

Console.WriteLine($"Comparing '{str1}' ({ShowBytes(str1)}) and '{str2}' ({ShowBytes(str2)}):");
Console.WriteLine("   With String.Compare:");
Console.WriteLine($"      Ordinal: {string.Compare(str1, str2, StringComparison.Ordinal)}");
Console.WriteLine("   With String.Equals:");
Console.WriteLine($"      Ordinal: {string.Equals(str1, str2, StringComparison.Ordinal)}");

string ShowBytes(string str)
{
    string hexString = string.Empty;
    for (int ctr = 0; ctr < str.Length; ctr++)
    {
        string result = Convert.ToInt32(str[ctr]).ToString("X4");
        result = " " + result.Substring(0, 2) + " " + result.Substring(2, 2);
        hexString += result;
    }
    return hexString.Trim();
}

// The example displays the following output:
//    Comparing 'Aa' (00 41 00 61) and 'A   a' (00 41 00 00 00 00 00 00 00 61):
//       With String.Compare:
//          Ordinal: 97
//       With String.Equals:
//          Ordinal: False

```

```
Module Program
    Sub Main()
        Dim str1 As String = "Aa"
        Dim str2 As String = "A" & New String(Convert.ToChar(0), 3) & "a"

        Console.WriteLine($"Comparing '{str1}' ({ShowBytes(str1)}) and '{str2}' ({ShowBytes(str2)}):")
        Console.WriteLine("   With String.Compare:")
        Console.WriteLine($"      Ordinal: {String.Compare(str1, str2, StringComparison.Ordinal)}")
        Console.WriteLine("   With String.Equals:")
        Console.WriteLine($"      Ordinal: {String.Equals(str1, str2, StringComparison.Ordinal)}")
    End Sub

    Function ShowBytes(str As String) As String
        Dim hexString As String = String.Empty

        For ctr As Integer = 0 To str.Length - 1
            Dim result As String = Convert.ToInt32(str.Chars(ctr)).ToString("X4")
            result = String.Concat(" ", result.Substring(0, 2), " ", result.Substring(2, 2))
            hexString &= result
        Next

        Return hexString.Trim()
    End Function

    ' The example displays the following output:
    '    Comparing 'Aa' (00 41 00 61) and 'A   a' (00 41 00 00 00 00 00 00 00 61):
    '       With String.Compare:
    '          Ordinal: 97
    '       With String.Equals:
    '          Ordinal: False
End Module

```

Case-insensitive ordinal comparisons are the next most conservative approach. These comparisons ignore most casing; for example, "windows" matches "Windows". When dealing with ASCII characters, this policy is equivalent to [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal), except that it ignores the usual ASCII casing. Therefore, any character in \[A, Z\] (\\u0041-\\u005A) matches the corresponding character in \[a,z\] (\\u0061-\\007A). Casing outside the ASCII range uses the invariant culture's tables. Therefore, the following comparison:

```
string.Compare(strA, strB, StringComparison.OrdinalIgnoreCase);

```

```
String.Compare(strA, strB, StringComparison.OrdinalIgnoreCase)

```

is equivalent to (but faster than) this comparison:

```
string.Compare(strA.ToUpperInvariant(), strB.ToUpperInvariant(), StringComparison.Ordinal);

```

```
String.Compare(strA.ToUpperInvariant(), strB.ToUpperInvariant(), StringComparison.Ordinal)

```

These comparisons are still very fast.

Both [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) and [StringComparison.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) use the binary values directly, and are best suited for matching. When you aren't sure about your comparison settings, use one of these two values. However, because they perform a byte-by-byte comparison, they don't sort by a linguistic sort order (like an English dictionary) but by a binary sort order. The results may look odd in most contexts if displayed to users.

Ordinal semantics are the default for [String.Equals](/en-us/dotnet/api/system.string.equals) overloads that don't include a [StringComparison](/en-us/dotnet/api/system.stringcomparison) argument (including the equality operator). In any case, we recommend that you call an overload that has a [StringComparison](/en-us/dotnet/api/system.stringcomparison) parameter.

### Linguistic string comparisons

Linguistic search and comparison routines decompose a string into collation elements and perform searches or comparisons on these elements. There's not necessarily a 1:1 mapping between a string's characters and its constituent collation elements. For example, a string of length 2 may consist of only a single collation element. When two strings are compared in a linguistic-aware fashion, the comparer checks whether the two strings' collation elements have the same semantic meaning, even if the string's literal characters are different.

Consider the string `"résumé"` and its four different representations described in the previous section. The following table shows each representation broken down into its collation elements.



| String | As collation elements |
| --- | --- |
| `"r\u00E9sum\u00E9"` | `"r" + "\u00E9" + "s" + "u" + "m" + "\u00E9"` |
| `"r\u00E9sume\u0301"` | `"r" + "\u00E9" + "s" + "u" + "m" + "e\u0301"` |
| `"re\u0301sum\u00E9"` | `"r" + "e\u0301" + "s" + "u" + "m" + "\u00E9"` |
| `"re\u0301sume\u0301"` | `"r" + "e\u0301" + "s" + "u" + "m" + "e\u0301"` |

A collation element corresponds loosely to what readers would think of as a single character or cluster of characters. It's conceptually similar to a [grapheme cluster](character-encoding-introduction#grapheme-clusters) but encompasses a somewhat larger umbrella.

Under a linguistic comparer, exact matches aren't necessary. Collation elements are instead compared based on their semantic meaning. For example, a linguistic comparer treats the substrings `"\u00E9"` and `"e\u0301"` as equal since they both semantically mean "a lowercase e with an acute accent modifier." This allows the `IndexOf` method to match the substring `"e\u0301"` within a larger string that contains the semantically equivalent substring `"\u00E9"`, as shown in the following code sample.

```
Console.WriteLine("r\u00E9sum\u00E9".IndexOf("e")); // "résumé": prints '-1' (not found)
Console.WriteLine("r\u00E9sum\u00E9".IndexOf("\u00E9")); // "résumé": prints '1'
Console.WriteLine("\u00E9".IndexOf("e\u0301")); // prints '0'

```

```
Sub IndexOfStringExample()
    Console.WriteLine(("r" & ChrW(&HE9) & "sum" & ChrW(&HE9)).IndexOf("e")) ' "résumé": prints '-1' (not found)
    Console.WriteLine(("r" & ChrW(&HE9) & "sum" & ChrW(&HE9)).IndexOf(ChrW(&HE9).ToString())) ' "résumé": prints '1'
    Console.WriteLine(ChrW(&HE9).ToString().IndexOf("e" & ChrW(&H301))) ' prints '0'
End Sub

```

As a consequence of this, two strings of different lengths may compare as equal if a linguistic comparison is used. Callers should take care not to special-case logic that deals with string length in such scenarios.

Culture-aware search and comparison routines are a special form of linguistic search and comparison routines. Under a culture-aware comparer, the concept of a collation element is extended to include information specific to the specified culture.

For example, [in the Hungarian alphabet](https://en.wikipedia.org/wiki/Hungarian_alphabet), when the two characters <dz> appear back-to-back, they are considered their own unique letter distinct from either <d> or <z>. This means that when <dz> is seen in a string, a Hungarian culture-aware comparer treats it as a single collation element.



| String | As collation elements | Remarks |
| --- | --- | --- |
| `"endz"` | `"e" + "n" + "d" + "z"` | (using a standard linguistic comparer) |
| `"endz"` | `"e" + "n" + "dz"` | (using a Hungarian culture-aware comparer) |

When using a Hungarian culture-aware comparer, the string `"endz"` does not end with the substring `"z"`, because <dz> and <z> are considered collation elements with different semantic meaning.

```
// Set thread culture to Hungarian
CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("hu-HU");
Console.WriteLine("endz".EndsWith("z")); // Prints 'False'

// Set thread culture to invariant culture
CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
Console.WriteLine("endz".EndsWith("z")); // Prints 'True'

```

```
' Set thread culture to Hungarian
CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("hu-HU")
Console.WriteLine("endz".EndsWith("z")) ' Prints 'False'

' Set thread culture to invariant culture
CultureInfo.CurrentCulture = CultureInfo.InvariantCulture
Console.WriteLine("endz".EndsWith("z")) ' Prints 'True'

```

Note

- **Behavior**: Linguistic and culture-aware comparers can undergo behavioral adjustments from time to time. Both ICU and the older Windows NLS facility are updated to account for how world languages change. For more information, see the blog post [Locale (culture) data churn](/en-us/archive/blogs/shawnste/locale-culture-data-churn). The _Ordinal_ comparer's behavior will never change since it performs exact bitwise searching and comparison. However, the _OrdinalIgnoreCase_ comparer's behavior may change as Unicode grows to encompass more character sets and corrects omissions in existing casing data.
- **Usage**: The comparers `StringComparison.InvariantCulture` and `StringComparison.InvariantCultureIgnoreCase` are linguistic comparers that are not culture-aware. That is, these comparers understand concepts such as the accented character é having multiple possible underlying representations, and that all such representations should be treated equal. But non-culture-aware linguistic comparers won't contain special handling for <dz> as distinct from <d> or <z>, as shown above. They also won't special-case characters like the German Eszett (ß).

.NET also offers the invariant globalization mode. This opt-in mode disables code paths that deal with linguistic search and comparison routines. In this mode, all operations use Ordinal or OrdinalIgnoreCase behaviors, regardless of what `CultureInfo` or `StringComparison` argument the caller provides. For more information, see [Runtime configuration options for globalization](../../core/runtime-config/globalization) and [.NET Core Globalization Invariant Mode](https://github.com/dotnet/runtime/blob/main/docs/design/features/globalization-invariant-mode.md).

### String operations that use the invariant culture

Comparisons with the invariant culture use the [CompareInfo](/en-us/dotnet/api/system.globalization.cultureinfo.compareinfo#system-globalization-cultureinfo-compareinfo) property returned by the static [CultureInfo.InvariantCulture](/en-us/dotnet/api/system.globalization.cultureinfo.invariantculture#system-globalization-cultureinfo-invariantculture) property. This behavior is the same on all systems; it translates any characters outside its range into what it believes are equivalent invariant characters. This policy can be useful for maintaining one set of string behavior across cultures, but it often provides unexpected results.

Case-insensitive comparisons with the invariant culture use the static [CompareInfo](/en-us/dotnet/api/system.globalization.cultureinfo.compareinfo#system-globalization-cultureinfo-compareinfo) property returned by the static [CultureInfo.InvariantCulture](/en-us/dotnet/api/system.globalization.cultureinfo.invariantculture#system-globalization-cultureinfo-invariantculture) property for comparison information as well. Any case differences among these translated characters are ignored.

Comparisons that use [StringComparison.InvariantCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantculture) and [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) work identically on ASCII strings. However, [StringComparison.InvariantCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantculture) makes linguistic decisions that might not be appropriate for strings that have to be interpreted as a set of bytes. The `CultureInfo.InvariantCulture.CompareInfo` object makes the [Compare](/en-us/dotnet/api/system.string.compare) method interpret certain sets of characters as equivalent. For example, the following equivalence is valid under the invariant culture:

InvariantCulture: a + ̊ = å

The LATIN SMALL LETTER A character "a" (\\u0061), when it's next to the COMBINING RING ABOVE character "+ " ̊" (\\u030a), is interpreted as the LATIN SMALL LETTER A WITH RING ABOVE character "å" (\\u00e5). As the following example shows, this behavior differs from ordinal comparison.

```
string separated = "\u0061\u030a";
string combined = "\u00e5";

Console.WriteLine($"Equal sort weight of {separated} and {combined} using InvariantCulture: {string.Compare(separated, combined, StringComparison.InvariantCulture) == 0}");

Console.WriteLine($"Equal sort weight of {separated} and {combined} using Ordinal: {string.Compare(separated, combined, StringComparison.Ordinal) == 0}");

// The example displays the following output:
//     Equal sort weight of a° and å using InvariantCulture: True
//     Equal sort weight of a° and å using Ordinal: False

```

```
Module Program
    Sub Main()
        Dim separated As String = ChrW(&H61) & ChrW(&H30A)
        Dim combined As String = ChrW(&HE5)

        Console.WriteLine("Equal sort weight of {0} and {1} using InvariantCulture: {2}",
                          separated, combined,
                          String.Compare(separated, combined, StringComparison.InvariantCulture) = 0)

        Console.WriteLine("Equal sort weight of {0} and {1} using Ordinal: {2}",
                          separated, combined,
                          String.Compare(separated, combined, StringComparison.Ordinal) = 0)

        ' The example displays the following output:
        '     Equal sort weight of a° and å using InvariantCulture: True
        '     Equal sort weight of a° and å using Ordinal: False
    End Sub
End Module

```

When interpreting file names, cookies, or anything else where a combination such as "å" can appear, ordinal comparisons still offer the most transparent and fitting behavior.

On balance, the invariant culture has few properties that make it useful for comparison. It does comparison in a linguistically relevant manner, which prevents it from guaranteeing full symbolic equivalence, but it isn't the choice for display in any culture. One of the few reasons to use [StringComparison.InvariantCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantculture) for comparison is to persist ordered data for a cross-culturally identical display. For example, if a large data file that contains a list of sorted identifiers for display accompanies an application, adding to this list would require an insertion with invariant-style sorting.

## How to choose a StringComparison member

The following table outlines the mapping from semantic string context to a [StringComparison](/en-us/dotnet/api/system.stringcomparison) enumeration member:



| Data | Behavior | Corresponding System.StringComparison<br> value |
| --- | --- | --- |
| Case-sensitive internal identifiers.<br> Case-sensitive identifiers in standards such as XML and HTTP.<br> Case-sensitive security-related settings. | A non-linguistic identifier, where bytes match exactly. | [Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) |
| Case-insensitive internal identifiers.<br> Case-insensitive identifiers in standards such as XML and HTTP.<br> File paths.<br> Registry keys and values.<br> Environment variables.<br> Resource identifiers (for example, handle names).<br> Case-insensitive security-related settings. | A non-linguistic identifier, where case is irrelevant. | [OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) |
| Some persisted, linguistically relevant data.<br> Display of linguistic data that requires a fixed sort order. | Culturally agnostic data that still is linguistically relevant. | [InvariantCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantculture)<br> -or-<br>[InvariantCultureIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantcultureignorecase) |
| Data displayed to the user.<br> Most user input. | Data that requires local linguistic customs. | [CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture)<br> -or-<br>[CurrentCultureIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentcultureignorecase) |

## Security implications

If your app uses string APIs for filtering or access control, use ordinal comparisons. Linguistic comparisons based on the current culture can produce unexpected results that vary by platform and locale. Code patterns like the following might be susceptible to security exploits:

```
//
// THIS SAMPLE CODE IS INCORRECT.
// DO NOT USE IT IN PRODUCTION.
//
bool ContainsHtmlSensitiveCharacters(string input)
{
    if (input.IndexOf("<") >= 0) { return true; }
    if (input.IndexOf("&") >= 0) { return true; }
    return false;
}

```

```
'
' THIS SAMPLE CODE IS INCORRECT.
' DO NOT USE IT IN PRODUCTION.
'
Function ContainsHtmlSensitiveCharacters(input As String) As Boolean
    If input.IndexOf("<") >= 0 Then Return True
    If input.IndexOf("&") >= 0 Then Return True
    Return False
End Function

```

Because the `string.IndexOf(string)` method uses a linguistic search by default, it's possible for a string to contain a literal `'<'` or `'&'` character and for `string.IndexOf(string)` to return `-1`, indicating that the search substring wasn't found. Code analysis rules CA1307 and CA1309 flag such call sites and alert the developer that there's a potential problem.

## Common string comparison methods in .NET

The following sections describe the methods that are most commonly used for string comparison.

### `String.Compare`

Default interpretation: [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture).

As the operation most central to string interpretation, all instances of these method calls should be examined to determine whether strings should be interpreted according to the current culture, or dissociated from the culture (symbolically). Typically, it's the latter, and a [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) comparison should be used instead.

The [System.Globalization.CompareInfo](/en-us/dotnet/api/system.globalization.compareinfo) class, which is returned by the [CultureInfo.CompareInfo](/en-us/dotnet/api/system.globalization.cultureinfo.compareinfo#system-globalization-cultureinfo-compareinfo) property, also includes a [Compare](/en-us/dotnet/api/system.globalization.compareinfo.compare) method that provides a large number of matching options (ordinal, ignoring white space, ignoring kana type, and so on) by means of the [CompareOptions](/en-us/dotnet/api/system.globalization.compareoptions) flag enumeration.

### `String.CompareTo`

Default interpretation: [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture).

This method doesn't currently offer an overload that specifies a [StringComparison](/en-us/dotnet/api/system.stringcomparison) type. It's usually possible to convert this method to the recommended [String.Compare(String, String, StringComparison)](/en-us/dotnet/api/system.string.compare#system-string-compare(system-string-system-string-system-stringcomparison)) form.

Types that implement the [IComparable](/en-us/dotnet/api/system.icomparable) and [IComparable](/en-us/dotnet/api/system.icomparable-1) interfaces implement this method. Because it doesn't offer the option of a [StringComparison](/en-us/dotnet/api/system.stringcomparison) parameter, implementing types often let the user specify a [StringComparer](/en-us/dotnet/api/system.stringcomparer) in their constructor. The following example defines a `FileName` class whose class constructor includes a [StringComparer](/en-us/dotnet/api/system.stringcomparer) parameter. This [StringComparer](/en-us/dotnet/api/system.stringcomparer) object is then used in the `FileName.CompareTo` method.

```
class FileName : IComparable
{
    private readonly StringComparer _comparer;

    public string Name { get; }

    public FileName(string name, StringComparer? comparer)
    {
        if (string.IsNullOrEmpty(name)) throw new ArgumentNullException(nameof(name));

        Name = name;

        if (comparer != null)
            _comparer = comparer;
        else
            _comparer = StringComparer.OrdinalIgnoreCase;
    }

    public int CompareTo(object? obj)
    {
        if (obj == null) return 1;

        if (obj is not FileName)
            return _comparer.Compare(Name, obj.ToString());
        else
            return _comparer.Compare(Name, ((FileName)obj).Name);
    }
}

```

```
Class FileName
    Implements IComparable

    Private ReadOnly _comparer As StringComparer

    Public ReadOnly Property Name As String

    Public Sub New(name As String, comparer As StringComparer)
        If (String.IsNullOrEmpty(name)) Then Throw New ArgumentNullException(NameOf(name))

        Me.Name = name

        If comparer IsNot Nothing Then
            _comparer = comparer
        Else
            _comparer = StringComparer.OrdinalIgnoreCase
        End If
    End Sub

    Public Function CompareTo(obj As Object) As Integer Implements IComparable.CompareTo
        If obj Is Nothing Then Return 1

        If TypeOf obj IsNot FileName Then
            Return _comparer.Compare(Name, obj.ToString())
        Else
            Return _comparer.Compare(Name, DirectCast(obj, FileName).Name)
        End If
    End Function
End Class

```

### `String.Equals`

Default interpretation: [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal).

The [String](/en-us/dotnet/api/system.string) class lets you test for equality by calling either the static or instance [Equals](/en-us/dotnet/api/system.string.equals) method overloads, or by using the static equality operator. The overloads and operator use ordinal comparison by default. However, we still recommend that you call an overload that explicitly specifies the [StringComparison](/en-us/dotnet/api/system.stringcomparison) type even if you want to perform an ordinal comparison; this makes it easier to search code for a certain string interpretation.

### `String.ToUpper` and `String.ToLower`

Default interpretation: [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture).

Be careful when you use the [String.ToUpper()](/en-us/dotnet/api/system.string.toupper#system-string-toupper) and [String.ToLower()](/en-us/dotnet/api/system.string.tolower#system-string-tolower) methods, because forcing a string to uppercase or lowercase is often used as a small normalization for comparing strings regardless of case. If so, consider using a case-insensitive comparison.

The [String.ToUpperInvariant](/en-us/dotnet/api/system.string.toupperinvariant) and [String.ToLowerInvariant](/en-us/dotnet/api/system.string.tolowerinvariant) methods are also available. [ToUpperInvariant](/en-us/dotnet/api/system.string.toupperinvariant) is the standard way to normalize case. Comparisons made using [StringComparison.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) are behaviorally the composition of two calls: calling [ToUpperInvariant](/en-us/dotnet/api/system.string.toupperinvariant) on both string arguments, and doing a comparison using [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal).

Overloads are also available for converting to uppercase and lowercase in a specific culture, by passing a [CultureInfo](/en-us/dotnet/api/system.globalization.cultureinfo) object that represents that culture to the method.

### `Char.ToUpper` and `Char.ToLower`

Default interpretation: [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture).

The [Char.ToUpper(Char)](/en-us/dotnet/api/system.char.toupper#system-char-toupper(system-char)) and [Char.ToLower(Char)](/en-us/dotnet/api/system.char.tolower#system-char-tolower(system-char)) methods work similarly to the [String.ToUpper()](/en-us/dotnet/api/system.string.toupper#system-string-toupper) and [String.ToLower()](/en-us/dotnet/api/system.string.tolower#system-string-tolower) methods described in the previous section.

### `String.StartsWith` and `String.EndsWith`

Default interpretation: [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture) (when the first parameter is a `string`), or [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) (when the first parameter is a `char`).

There's an inconsistency in how the default overloads of these methods perform comparisons. Overloads that accept a `char` parameter perform an ordinal comparison, but overloads that accept a `string` parameter perform a culture-sensitive comparison and may ignore non-printing characters.

### `String.IndexOf` and `String.LastIndexOf`

Default interpretation: [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture).

There's a lack of consistency in how the default overloads of these methods perform comparisons. All [String.IndexOf](/en-us/dotnet/api/system.string.indexof) and [String.LastIndexOf](/en-us/dotnet/api/system.string.lastindexof) methods that include a [Char](/en-us/dotnet/api/system.char) parameter perform an ordinal comparison, but the default [String.IndexOf](/en-us/dotnet/api/system.string.indexof) and [String.LastIndexOf](/en-us/dotnet/api/system.string.lastindexof) methods that include a [String](/en-us/dotnet/api/system.string) parameter perform a culture-sensitive comparison.

If you call the [String.IndexOf(String)](/en-us/dotnet/api/system.string.indexof#system-string-indexof(system-string)) or [String.LastIndexOf(String)](/en-us/dotnet/api/system.string.lastindexof#system-string-lastindexof(system-string)) method and pass it a string to locate in the current instance, we recommend that you call an overload that explicitly specifies the [StringComparison](/en-us/dotnet/api/system.stringcomparison) type. The overloads that include a [Char](/en-us/dotnet/api/system.char) argument don't allow you to specify a [StringComparison](/en-us/dotnet/api/system.stringcomparison) type.

### `String.Contains`

Default interpretation: [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal).

Unlike [String.IndexOf](/en-us/dotnet/api/system.string.indexof), the [String.Contains](/en-us/dotnet/api/system.string.contains) method uses an ordinal comparison by default for both `char` and `string` overloads. However, you should still pass an explicit [StringComparison](/en-us/dotnet/api/system.stringcomparison) argument when the intent matters, to make the behavior clear at the call site.

### `MemoryExtensions.AsSpan.IndexOfAny` and the `SearchValues<T>` type

.NET 8 introduced the [SearchValues](/en-us/dotnet/api/system.buffers.searchvalues-1) type, which provides an optimized solution for searching for specific sets of characters or bytes within spans.

If you're comparing a string against a fixed set of known values repeatedly, consider using the [SearchValues.Contains(T)](/en-us/dotnet/api/system.buffers.searchvalues-1.contains#system-buffers-searchvalues-1-contains(-0)) method instead of chained comparisons or LINQ-based approaches. `SearchValues<T>` can precompute internal lookup structures and optimize the comparison logic based on the provided values. To see performance benefits, create and cache the `SearchValues<string>` instance once, then reuse it for comparisons:

```
using System.Buffers;

namespace ExampleCode;

internal partial class DemoCode
{
    private static readonly SearchValues<string> Commands =
        SearchValues.Create(
            ["start", "run", "go", "begin", "commence"],
            StringComparison.OrdinalIgnoreCase);

    void ProcessCommand(string command)
    {
        if (Commands.Contains(command))
        {
            // ...
        }
    }
}

```

```
Imports System.Buffers

Namespace ExampleCode
    Partial Friend Class DemoCode

        Private Shared ReadOnly Commands As SearchValues(Of String) =
            SearchValues.Create(
                {"start", "run", "go", "begin", "commence"},
                StringComparison.OrdinalIgnoreCase)

        Sub ProcessCommand(command As String)
            If Commands.Contains(command) Then
                ' ...
            End If
        End Sub

    End Class
End Namespace

```

In .NET 9, `SearchValues` was extended to support searching for substrings within a larger string. For an example, see [ expansion](../../core/whats-new/dotnet-9/libraries#searchvalues-expansion).

## Methods that perform string comparison indirectly

Some non-string methods that have string comparison as a central operation use the [StringComparer](/en-us/dotnet/api/system.stringcomparer) type. The [StringComparer](/en-us/dotnet/api/system.stringcomparer) class includes six static properties that return [StringComparer](/en-us/dotnet/api/system.stringcomparer) instances whose [StringComparer.Compare](/en-us/dotnet/api/system.stringcomparer.compare) methods perform the following types of string comparisons:

- Culture-sensitive string comparisons using the current culture. This [StringComparer](/en-us/dotnet/api/system.stringcomparer) object is returned by the [StringComparer.CurrentCulture](/en-us/dotnet/api/system.stringcomparer.currentculture#system-stringcomparer-currentculture) property.
- Case-insensitive comparisons using the current culture. This [StringComparer](/en-us/dotnet/api/system.stringcomparer) object is returned by the [StringComparer.CurrentCultureIgnoreCase](/en-us/dotnet/api/system.stringcomparer.currentcultureignorecase#system-stringcomparer-currentcultureignorecase) property.
- Culture-insensitive comparisons using the word comparison rules of the invariant culture. This [StringComparer](/en-us/dotnet/api/system.stringcomparer) object is returned by the [StringComparer.InvariantCulture](/en-us/dotnet/api/system.stringcomparer.invariantculture#system-stringcomparer-invariantculture) property.
- Case-insensitive and culture-insensitive comparisons using the word comparison rules of the invariant culture. This [StringComparer](/en-us/dotnet/api/system.stringcomparer) object is returned by the [StringComparer.InvariantCultureIgnoreCase](/en-us/dotnet/api/system.stringcomparer.invariantcultureignorecase#system-stringcomparer-invariantcultureignorecase) property.
- Ordinal comparison. This [StringComparer](/en-us/dotnet/api/system.stringcomparer) object is returned by the [StringComparer.Ordinal](/en-us/dotnet/api/system.stringcomparer.ordinal#system-stringcomparer-ordinal) property.
- Case-insensitive ordinal comparison. This [StringComparer](/en-us/dotnet/api/system.stringcomparer) object is returned by the [StringComparer.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparer.ordinalignorecase#system-stringcomparer-ordinalignorecase) property.

### `Array.Sort` and `Array.BinarySearch`

Default interpretation: [StringComparison.CurrentCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-currentculture).

When you store any data in a collection, or read persisted data from a file or database into a collection, switching the current culture can invalidate the invariants in the collection. The [Array.BinarySearch](/en-us/dotnet/api/system.array.binarysearch) method assumes that the elements in the array to be searched are already sorted. To sort any string element in the array, the [Array.Sort](/en-us/dotnet/api/system.array.sort) method calls the [String.Compare](/en-us/dotnet/api/system.string.compare) method to order individual elements. Using a culture-sensitive comparer can be dangerous if the culture changes between the time that the array is sorted and its contents are searched. For example, in the following code, storage and retrieval operate on the comparer that is provided implicitly by the `Thread.CurrentThread.CurrentCulture` property. If the culture can change between the calls to `StoreNames` and `DoesNameExist`, and especially if the array contents are persisted somewhere between the two method calls, the binary search may fail.

```
// Incorrect
string[] _storedNames;

public void StoreNames(string[] names)
{
    _storedNames = new string[names.Length];

    // Copy the array contents into a new array
    Array.Copy(names, _storedNames, names.Length);

    Array.Sort(_storedNames); // Line A
}

public bool DoesNameExist(string name) =>
    Array.BinarySearch(_storedNames, name) >= 0; // Line B

```

```
' Incorrect
Dim _storedNames As String()

Sub StoreNames(names As String())
    ReDim _storedNames(names.Length - 1)

    ' Copy the array contents into a new array
    Array.Copy(names, _storedNames, names.Length)

    Array.Sort(_storedNames) ' Line A
End Sub

Function DoesNameExist(name As String) As Boolean
    Return Array.BinarySearch(_storedNames, name) >= 0 ' Line B
End Function

```

A recommended variation appears in the following example, which uses the same ordinal (culture-insensitive) comparison method both to sort and to search the array. The change code is reflected in the lines labeled `Line A` and `Line B` in the two examples.

```
// Correct
string[] _storedNames;

public void StoreNames(string[] names)
{
    _storedNames = new string[names.Length];

    // Copy the array contents into a new array
    Array.Copy(names, _storedNames, names.Length);

    Array.Sort(_storedNames, StringComparer.Ordinal); // Line A
}

public bool DoesNameExist(string name) =>
    Array.BinarySearch(_storedNames, name, StringComparer.Ordinal) >= 0; // Line B

```

```
' Correct
Dim _storedNames As String()

Sub StoreNames(names As String())
    ReDim _storedNames(names.Length - 1)

    ' Copy the array contents into a new array
    Array.Copy(names, _storedNames, names.Length)

    Array.Sort(_storedNames, StringComparer.Ordinal) ' Line A
End Sub

Function DoesNameExist(name As String) As Boolean
    Return Array.BinarySearch(_storedNames, name, StringComparer.Ordinal) >= 0 ' Line B
End Function

```

If this data is persisted and moved across cultures, and sorting is used to present this data to the user, you might consider using [StringComparison.InvariantCulture](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-invariantculture), which operates linguistically for better user output but is unaffected by changes in culture. The following example modifies the two previous examples to use the invariant culture for sorting and searching the array.

```
// Correct
string[] _storedNames;

public void StoreNames(string[] names)
{
    _storedNames = new string[names.Length];

    // Copy the array contents into a new array
    Array.Copy(names, _storedNames, names.Length);

    Array.Sort(_storedNames, StringComparer.InvariantCulture); // Line A
}

public bool DoesNameExist(string name) =>
    Array.BinarySearch(_storedNames, name, StringComparer.InvariantCulture) >= 0; // Line B

```

```
' Correct
Dim _storedNames As String()

Sub StoreNames(names As String())
    ReDim _storedNames(names.Length - 1)

    ' Copy the array contents into a new array
    Array.Copy(names, _storedNames, names.Length)

    Array.Sort(_storedNames, StringComparer.InvariantCulture) ' Line A
End Sub

Function DoesNameExist(name As String) As Boolean
    Return Array.BinarySearch(_storedNames, name, StringComparer.InvariantCulture) >= 0 ' Line B
End Function

```

### Collections example: `Hashtable` constructor

Hashing strings provides a second example of an operation that is affected by the way in which strings are compared.

The following example instantiates a [Hashtable](/en-us/dotnet/api/system.collections.hashtable) object by passing it the [StringComparer](/en-us/dotnet/api/system.stringcomparer) object that is returned by the [StringComparer.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparer.ordinalignorecase#system-stringcomparer-ordinalignorecase) property. Because a class [StringComparer](/en-us/dotnet/api/system.stringcomparer) that is derived from [StringComparer](/en-us/dotnet/api/system.stringcomparer) implements the [IEqualityComparer](/en-us/dotnet/api/system.collections.iequalitycomparer) interface, its [GetHashCode](/en-us/dotnet/api/system.collections.iequalitycomparer.gethashcode) method is used to compute the hash code of strings in the hash table.

```
using System.IO;
using System.Collections;

const int InitialCapacity = 100;

Hashtable creationTimeByFile = new(InitialCapacity, StringComparer.OrdinalIgnoreCase);
string directoryToProcess = Directory.GetCurrentDirectory();

// Fill the hash table
PopulateFileTable(directoryToProcess);

// Get some of the files and try to find them with upper cased names
foreach (var file in Directory.GetFiles(directoryToProcess))
    PrintCreationTime(file.ToUpper());

void PopulateFileTable(string directory)
{
    foreach (string file in Directory.GetFiles(directory))
        creationTimeByFile.Add(file, File.GetCreationTime(file));
}

void PrintCreationTime(string targetFile)
{
    object? dt = creationTimeByFile[targetFile];

    if (dt is DateTime value)
        Console.WriteLine($"File {targetFile} was created at time {value}.");
    else
        Console.WriteLine($"File {targetFile} does not exist.");
}

```

```
Imports System.IO

Module Program
    Const InitialCapacity As Integer = 100

    Private ReadOnly s_creationTimeByFile As New Hashtable(InitialCapacity, StringComparer.OrdinalIgnoreCase)
    Private ReadOnly s_directoryToProcess As String = Directory.GetCurrentDirectory()

    Sub Main()
        ' Fill the hash table
        PopulateFileTable(s_directoryToProcess)

        ' Get some of the files and try to find them with upper cased names
        For Each File As String In Directory.GetFiles(s_directoryToProcess)
            PrintCreationTime(File.ToUpper())
        Next
    End Sub

    Sub PopulateFileTable(directoryPath As String)
        For Each file As String In Directory.GetFiles(directoryPath)
            s_creationTimeByFile.Add(file, IO.File.GetCreationTime(file))
        Next
    End Sub

    Sub PrintCreationTime(targetFile As String)
        Dim dt As Object = s_creationTimeByFile(targetFile)

        If TypeOf dt Is Date Then
            Console.WriteLine($"File {targetFile} was created at time {DirectCast(dt, Date)}.")
        Else
            Console.WriteLine($"File {targetFile} does not exist.")
        End If
    End Sub
End Module

```

### Collections example: `SortedSet<T>` and `List<T>.Sort`

The same locale-sensitivity issue applies when instantiating a sorted collection of strings or sorting an existing string-based collection. Always specify an explicit comparer:

```
// Words to sort
string[] values = [ "able", "ångström", "apple", "Æble",
            "Windows", "Visual Studio" ];

//
// Potentially incorrect code - behavior might vary based on locale.
//
SortedSet<string> mySet = [.. values]; // No comparer specified

List<string> list = [.. values];
list.Sort(); // No comparer specified

//
// Corrected code - uses ordinal sorting; doesn't vary by locale.
//
SortedSet<string> mySet2 = new(values, StringComparer.Ordinal);

List<string> list2 = [.. values];
list2.Sort(StringComparer.Ordinal);

```

```
' Words to sort
Dim values As String() = {"able", "ångström", "apple", "Æble",
                          "Windows", "Visual Studio"}

'
' Potentially incorrect code - behavior might vary based on locale.
'
Dim mySet As New SortedSet(Of String)(values) ' No comparer specified

Dim list As New List(Of String)(values)
list.Sort() ' No comparer specified

'
' Corrected code - uses ordinal sorting; doesn't vary by locale.
'
Dim mySet2 As New SortedSet(Of String)(values, StringComparer.Ordinal)

Dim list2 As New List(Of String)(values)
list2.Sort(StringComparer.Ordinal)

```

## Differences between .NET and .NET Framework

.NET and .NET Framework handle globalization differently. .NET Framework on Windows uses the operating system's [National Language Support (NLS)](/en-us/windows/win32/intl/national-language-support) facility for linguistic string comparisons. .NET uses the [International Components for Unicode (ICU)](https://icu.unicode.org/) library for linguistic string comparisons on all supported platforms.

Because ICU and NLS implement different logic in their linguistic comparers, the results of string methods that use culture-sensitive comparison can differ between .NET and .NET Framework. This matters for any method that uses a linguistic comparer by default, including:

- [String.Compare](/en-us/dotnet/api/system.string.compare)
- [String.EndsWith](/en-us/dotnet/api/system.string.endswith) (when the first parameter is a `string`)
- [String.IndexOf](/en-us/dotnet/api/system.string.indexof) (when the first parameter is a `string`)
- [String.StartsWith](/en-us/dotnet/api/system.string.startswith) (when the first parameter is a `string`)
- [String.ToLower](/en-us/dotnet/api/system.string.tolower)
- [String.ToLowerInvariant](/en-us/dotnet/api/system.string.tolowerinvariant)
- [String.ToUpper](/en-us/dotnet/api/system.string.toupper)
- [String.ToUpperInvariant](/en-us/dotnet/api/system.string.toupperinvariant)
- [System.Globalization.TextInfo](/en-us/dotnet/api/system.globalization.textinfo) (most members)
- [System.Globalization.CompareInfo](/en-us/dotnet/api/system.globalization.compareinfo) (most members)
- [Array.Sort](/en-us/dotnet/api/system.array.sort) (when sorting arrays of strings)
- [List<T>.Sort()](/en-us/dotnet/api/system.collections.generic.list-1.sort#system-collections-generic-list-1-sort) (when the list elements are strings)
- [System.Collections.Generic.SortedDictionary<TKey,TValue>](/en-us/dotnet/api/system.collections.generic.sorteddictionary-2) (when the keys are strings)
- [System.Collections.Generic.SortedList<TKey,TValue>](/en-us/dotnet/api/system.collections.generic.sortedlist-2) (when the keys are strings)
- [System.Collections.Generic.SortedSet<T>](/en-us/dotnet/api/system.collections.generic.sortedset-1) (when the set contains strings)

Note

This is not an exhaustive list of affected APIs.

One notable difference is the handling of embedded null and other control characters. When you use a linguistic comparer under NLS, some control characters such as the null character ( `\0`) might be treated as ignorable in certain comparison contexts. Under ICU, these characters are treated as actual characters in the string. This can cause `string.IndexOf(string)` to return different results when the search string contains a null character.

For example, the following code can produce a different answer depending on the current runtime:

```
const string greeting = "Hel\0lo";
Console.WriteLine($"{greeting.IndexOf("\0")}");

// The snippet prints:
//
// '3' when running on .NET Framework and .NET Core 2.x - 3.x (Windows)
// '0' when running on .NET 5 or later (Windows)
// '0' when running on .NET Core 2.x - 3.x or .NET 5 (non-Windows)
// '3' when running on .NET Core 2.x or .NET 5+ (in invariant mode)

```

```
Const greeting As String = "Hel" & vbNullChar & "lo"
Console.WriteLine($"{greeting.IndexOf(CStr(vbNullChar))}")

' The snippet prints:
'
' '3' when running on .NET Framework and .NET Core 2.x - 3.x (Windows)
' '0' when running on .NET 5 or later (Windows)
' '0' when running on .NET Core 2.x - 3.x or .NET 5 (non-Windows)
' '3' when running on .NET Core 2.x or .NET 5+ (in invariant mode)

```

The best way to avoid these cross-platform and cross-implementation surprises is to always pass an explicit [StringComparison](/en-us/dotnet/api/system.stringcomparison) argument to string comparison methods, and to use [StringComparison.Ordinal](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinal) or [StringComparison.OrdinalIgnoreCase](/en-us/dotnet/api/system.stringcomparison#system-stringcomparison-ordinalignorecase) for non-linguistic comparisons.

If you migrate an application from .NET Framework to .NET and rely on legacy NLS behaviors on Windows, you can configure the application to use NLS. For more information, see [.NET globalization and ICU](../../core/extensions/globalization-icu).

## See also

- [Globalization in .NET apps](../../core/extensions/globalization)
- [.NET globalization and ICU](../../core/extensions/globalization-icu)
- [How to compare strings in C#](../../csharp/fundamentals/strings/common-tasks/compare)

Collaborate with us on GitHub

The source for this content can be found on GitHub, where you can also create and review issues and pull requests. For more information, see [our contributor guide](https://learn.microsoft.com/contribute/content/dotnet/dotnet-contribute).

![](images/37258a983459ae1c2e4f1e551665f388-image.svg)![](images/37258a983459ae1c2e4f1e551665f388-image.svg)

.NET

Open a documentation issue [Provide product feedback](https://aka.ms/feedback/report?space=61)

---

## Feedback

Was this page helpful?

YesNoNo

Need help with this topic?

Want to try using Ask Learn to clarify or guide you through this topic?

Ask LearnAsk Learn

Suggest a fix?

---

## Additional resources

---

- Last updated on
2026-02-26

### In this article

Was this page helpful?

Need help with this topic?

Want to try using Ask Learn to clarify or guide you through this topic?

Ask LearnAsk Learn

Suggest a fix?

