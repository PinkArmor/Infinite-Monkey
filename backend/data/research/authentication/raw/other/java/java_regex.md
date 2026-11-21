Chapter 15. Expressions


---

# Chapter 15. Expressions

Table of Contents

Much of the work in a program is done by evaluatingexpressions, either for their side effects, suchas assignments to variables, or for their values, which can be used asarguments or operands in larger expressions, or to affect theexecution sequence in statements, or both.

This chapter specifies the meanings of expressions and the rules fortheir evaluation.

## 15.1. Evaluation, Denotation, and Result

If an expression denotes a variable, and a value is required for usein further evaluation, then the value of that variable is used. Inthis context, if the expression denotes a variable or a value, we mayspeak simply of the value of the expression.

An expression denotes nothing if and only if it is a method invocation( [§15.12](jls-15.html#jls-15.12)) that invokes a method that does notreturn a value, that is, a method declared `void`( [§8.4](jls-8.html#jls-8.4)). Such an expression can be used only as anexpression statement ( [§14.8](jls-14.html#jls-14.8)) or as thesingle expression of a lambda body ( [§15.27.2](jls-15.html#jls-15.27.2)),because every other context in which an expression can appear requiresthe expression to denote something. An expression statementor lambda body that is a method invocation mayalso invoke a method that produces a result; in this case the valuereturned by the method is quietly discarded.

Evaluation of an expression can produce side effects, becauseexpressions may contain embedded assignments, increment operators,decrement operators, method invocations, and, in `switch`expressions, arbitrary statements.

An expression occurs in either:

- The declaration of some class or interface that is
-  being
- declared: in a field initializer, in a static initializer, in
-  an
- instance initializer, in a constructor declaration, in a
-  method
- declaration, or in an
-  annotation.
- An annotation on the declaration of a module, a package, or
-  a
- top level class or
-  interface.

## 15.2. Forms of Expressions

Expressions can be broadly categorized into one of the followingsyntactic forms:

- Expression names ( 
- [§6.5.6](jls-6.html#jls-6.5.6)
- )
- Primary expressions ( 
- [§15.8](jls-15.html#jls-15.8)
-  -
- [§15.13](jls-15.html#jls-15.13)
- )
- Unary operator expressions ( 
- [§15.14](jls-15.html#jls-15.14)
-  -
- [§15.16](jls-15.html#jls-15.16)
- )
- Binary operator expressions ( 
- [§15.17](jls-15.html#jls-15.17)
-  -
- [§15.24](jls-15.html#jls-15.24)
- ,
-  and
- [§15.26](jls-15.html#jls-15.26)
- )
- Ternary operator expressions ( 
- [§15.25](jls-15.html#jls-15.25)
- )
- Lambda expressions ( 
- [§15.27](jls-15.html#jls-15.27)
- )
- `switch`
-  expressions ( 
- [§15.28](jls-15.html#jls-15.28)
- )

Precedence among operators is managed by a hierarchy of grammarproductions. The lowest precedence operator is the arrow of a lambdaexpression ( `->`), followed by the assignment operators. Thus, allexpressions are syntactically included in theLambdaExpression andAssignmentExpression nonterminals:

Expression:

[LambdaExpression](jls-15.html#jls-LambdaExpression)

[AssignmentExpression](jls-15.html#jls-AssignmentExpression)

When some expressions appear in certain contexts, they are consideredpoly expressions. The following forms ofexpressions may be poly expressions:

- Parenthesized expressions ( 
- [§15.8.5](jls-15.html#jls-15.8.5)
- )
- Class instance creation
-  expressions
- ( 
- [§15.9](jls-15.html#jls-15.9)
- )
- Method invocation
-  expressions
- ( 
- [§15.12](jls-15.html#jls-15.12)
- )
- Method reference
-  expressions
- ( 
- [§15.13](jls-15.html#jls-15.13)
- )
- Conditional expressions ( 
- [§15.25](jls-15.html#jls-15.25)
- )
- Lambda expressions ( 
- [§15.27](jls-15.html#jls-15.27)
- )
- `switch`
-  expressions ( 
- [§15.28](jls-15.html#jls-15.28)
- )

The rules determining whether an expression of one of these forms is apoly expression are given in the individual sections that specifythese forms of expressions.

Expressions that are not poly expressions are standaloneexpressions. Standalone expressions are expressions of theforms above when determined not to be poly expressions, as well as allexpressions of all other forms. Expressions of all other forms aresaid to have a standalone form.

Some expressions have a value that can be determined at compile time.These are constant expressions ( [§15.29](jls-15.html#jls-15.29)).

## 15.3. Type of an Expression

If an expression denotes a variable or a value, then the expressionhas a type known at compile time. The type of a standalone expressioncan be determined entirely from the contents of the expression; incontrast, the type of a poly expression may be influenced by theexpression's target type ( [§5 ( )](jls-5.html)). The rules fordetermining the type of an expression are explained separately belowfor each kind of expression.

The value of an expression is assignment compatible( [§5.2](jls-5.html#jls-5.2)) with the type of the expression, unlessheap pollution occurs ( [§4.12.2](jls-4.html#jls-4.12.2)).

Likewise, the value stored in a variable is always compatible with thetype of the variable, unless heap pollution occurs.

In other words, the value of an expression whose type is T is alwayssuitable for assignment to a variable of type T.

Note that if the type of an expression is a class type which names theclass C, then the declaration of class C as `final` or `sealed`( [§8.1.1.2](jls-8.html#jls-8.1.1.2)) has implications for the value of theexpression:

- If C is 
- `final`
- , then the expression is guaranteed to have
-  a
- value that is either (i) the null reference, or (ii) an object
-  whose
- class is C itself, because 
- `final`
-  classes have no
-  subclasses.
- If C is 
- `sealed`
- , then the expression is guaranteed to have
-  a
- value that is either (i) the null reference, (ii) an object
-  whose
- class is C itself, or (iii) assignment compatible with one of
-  the
- permitted direct subclasses of C ( 
- [§8.1.6](jls-8.html#jls-8.1.6)
- ).
- If C is freely extensible, then the expression is guaranteed
-  to
- have a value that is either (i) the null reference, (ii) an
-  object
- whose class is C itself, or (iii) assignment compatible with
-  C.

## 15.4. Floating-point Expressions

A floating-point expression is an expression whose type is `float` or`double` ( [§4.2.3](jls-4.html#jls-4.2.3)). Floating-point expressions oftype `float` denote values that exactly correspond to the valuesrepresentable in the 32-bit IEEE 754 binary32 format. Floating-pointexpressions of type `double` denote values that exactly correspond tothe values representable in the 64-bit IEEE 754 binary64 format.

Many of the comparison and numerical operators of the Java programming language thatcan be used to form floating-point expressions correspond to IEEE 754operations, as do the conversions that act on floating-point values( [Table 15.4-A](jls-15.html#jls-15.4-200-A)).

Table 15.4-A. Correspondence with IEEE 754 operations



| Operator/Conversion | IEEE 754 operation |
| --- | --- |
| The numerical comparison operators `<`,<br> `<=`, `>`, and `>=`<br> ( [§15.20.1](jls-15.html#jls-15.20.1)) | compareQuietLess, compareQuietLessEqual,<br> compareQuietGreater, compareQuietGreaterEqual |
| The numerical equality operators `==` and `!=`<br> ( [§15.21.1](jls-15.html#jls-15.21.1)) | compareQuietEqual, compareQuietNotEqual |
| The unary minus operator `-`<br> ( [§15.15.4](jls-15.html#jls-15.15.4)) | negate |
| The multiplicative operators `*` and `/`<br> ( [§15.17.1](jls-15.html#jls-15.17.1), [§15.17.2](jls-15.html#jls-15.17.2)) | multiplication, division |
| The additive operators `+` and `-`<br> ( [§15.18.2](jls-15.html#jls-15.18.2)) | addition, subtraction |
| Widening primitive conversion from an integral type<br> ( [§5.1.2](jls-5.html#jls-5.1.2)) | convertFromInt |
| Narrowing primitive conversion to an integral type<br> ( [§5.1.3](jls-5.html#jls-5.1.3)) | convertToIntegerTowardZero |
| Conversion between `float` and `double` | convertFormat |

The floating-point remainder operator `%`( [§15.17.3](jls-15.html#jls-15.17.3)) does not correspond to the IEEE 754remainder operation.

Some IEEE 754 operations without correspondingoperators in the Java programming language are provided via methods in the`Math` and `StrictMath` classes,including the `sqrt` method for the IEEE 754squareRoot operation, the `fma` method for the IEEE754 fusedMultiplyAdd operation, and the `IEEEremainder`method for the IEEE 754 remainder operation.

The Java programming language requires support of IEEE 754subnormal floating-point numbers andgradual underflow, which make it easier to provedesirable properties of particular numerical algorithms.Floating-point operations do not "flush to zero" if the calculatedresult is a subnormal number.

The result of a floating-point operator of the Java programming language must matchthe result of the corresponding IEEE 754 operation on the same operands.For finite results, this implies the sign, significand, and exponent ofthe floating-point result must all be those specified by IEEE 754.

The requirement for matching sign, significand, andexponent precludes some transformations that might be allowed iffloating-point behavior was less precisely specified. For example,`-x` cannot generally be replaced by `(0.0 -
x)` because the sign of the result will differ if`x` is `-0.0`. Also, other possiblyvalue-changing transformation such as replacing `(a * b +
c)` with a call to a fused multiply-accumulate library methodare not allowed unless the result can be proven to be identical.

There are no circumstances where the evaluation of a floating-pointexpression may use intermediate results that have more precision ormore exponent range than indicated by the expression's type.

A floating-point operation that overflows produces a signed infinity.

A floating-point operation that underflows produces a subnormal valueor a signed zero.

A floating-point operation that has no unique mathematically definedresult produces NaN.

All numeric operations with NaN as an operand produce NaN as a result.

Since NaN is unordered, any numerical comparison operation involving oneor two NaNs returns `false`, any `==` comparison involving NaNreturns `false`, and any `!=` comparison involving NaN returns`true`.

Floating-point arithmetic is an approximation to real arithmetic.While there are an infinite number of real numbers, a particularfloating-point format only has a finite number of values.In the Java programming language, a rounding policy is afunction used to map from a real number to a floating-point valuein a given format. For real numbers in the representable range of afloating-point format, a continuous segment of the real numberline is mapped to a single floating-point value. The real numberwhose value is numerically equal to a floating-point value ismapped to that floating-point value; for example, the real number1.5 is mapped to the floating-point value 1.5 in a given format.The Java programming language defines two rounding policies, as follows:

- The _round to nearest_ rounding policy applies
to all floating-point operators except for (i) conversion to an
integer value, and (ii) floating-point remainder.
Under the round to nearest rounding policy,
inexact results must be rounded to the representable value
nearest to the infinitely precise result; if the two nearest
representable values are equally near, then the value whose
least significant bit is zero is chosen.

The round to nearest rounding policy corresponds to the defaultrounding-direction attribute for binary arithmetic in IEEE 754,roundTiesToEven.

The roundTiesToEvenrounding-direction attribute was known as the "round to nearest"rounding mode in the 1985 version of the IEEE 754 Standard.The rounding policy in the Java programming language is named afterthis rounding mode.

- The _round toward zero_ rounding policy applies
to (i) conversion of a floating-point value to an integer value
( [§5.1.3](jls-5.html#jls-5.1.3 "5.1.3. Narrowing Primitive Conversion")), and (ii) floating-point remainder
( [§15.17.3](jls-15.html#jls-15.17.3 "15.17.3. Remainder Operator %")). Under the round toward zero
rounding policy, inexact results are rounded to the nearest
representable value that is not greater in magnitude than the
infinitely precise result. For conversion to integer, the
round toward zero rounding policy is equivalent to
truncation where fractional significand bits are discarded.

The round toward zero rounding policy corresponds to theroundTowardZero rounding-directionattribute for binary arithmetic in IEEE 754.

The roundTowardZerorounding-direction attribute was known as the "round toward zero"rounding mode in the 1985 version of the IEEE 754 Standard.The rounding policy in the Java programming language is named afterthis rounding mode.

The Java programming language requires that every floating-point operator roundsits floating-point result to the result precision. The rounding policyused for each floating-point operator is either round to nearest orround toward zero, as specified above.

Java 1.0 and 1.1 required strict evaluation offloating-point expressions. Strict evaluation means that each `float`operand corresponds to a value representable in the IEEE 754binary32 format, each `double` operand corresponds to a valuerepresentable in the IEEE 754 binary64 format, and eachfloating-point operator with a corresponding IEEE 754 operation matchesthe IEEE 754 result for the same operands.

Strict evaluation provides predictable results, but caused performanceproblems in the Java Virtual Machine implementations for some processor familiescommon in the Java 1.0/1.1 era. Consequently, in Java 1.2 through JavaSE 16, the Java SE Platform allowed a Java Virtual Machine implementation to have one ortwo value sets associated with eachfloating-point type. The `float` type was associated with thefloat value set and thefloat-extended-exponent value set, while the`double` type was associated with the double valueset and the double-extended-exponent valueset. The float value set corresponded to the valuesrepresentable in the IEEE 754 binary32 format; thefloat-extended-exponent value set had the same number of precisionbits but larger exponent range. Similarly, the double value setcorresponded to the values representable in the IEEE 754 binary64format; the double-extended-exponent value set had the same number ofprecision bits but larger exponent range. Allowing use of theextended-exponent value sets by default ameliorated the performanceproblems on some processor families.

For compatibility, Java 1.2 allowed the programmerto forbid an implementation from using the extended-exponent valuesets. The programmer expressed this by placing the `strictfp` modifieron the declaration of a class, interface, or method. `strictfp`constrained the floating-point semantics of any enclosed expressionsto use the float value set for `float` expressions and the doublevalue set for `double` expressions, ensuring the results of suchexpressions were fully predictable. Code modified by `strictfp` thushad the same floating-point semantics as specified in Java 1.0 and1.1.

In Java SE 17 and later, the Java SE Platform always requires strictevaluation of floating-point expressions. Newer members of theprocessor families that had performance problems implementing strictevaluation no longer have that difficulty. This specification nolonger associates `float` and `double` with the four value setsdescribed above, and the `strictfp` modifier no longer affects theevaluation of floating-point expressions. For compatibility,`strictfp` remains a keyword in Java SE 20 ( [§3.8](jls-3.html#jls-3.8))and continues to have restrictions on its use ( [§8.4.3](jls-8.html#jls-8.4.3), [§9.4](jls-9.html#jls-9.4)), although Javacompilers are encouraged to warn the programmer about its obsoletestatus. Future versions of the Java programming language may redefine or remove the`strictfp` keyword.

## 15.5. Expressions and Run-Time Checks

If the type of an expression is a primitive type, then the value ofthe expression is of that same primitive type.

If the type of an expression is a reference type, then the class ofthe referenced object, or even whether the value is a reference to anobject rather than `null`, is not necessarily known at compiletime. There are a few places in the Java programming language where the actual classof a referenced object affects program execution in a manner thatcannot be deduced from the type of the expression. They are asfollows:

- Method invocation ( 
- [§15.12](jls-15.html#jls-15.12)
- ). The
-  particular
- method used for an invocation 
- `o.m(...)`
-  is
- chosen based on the methods that are part of the class
-  or
- interface that is the type of 
- `o`
- . For
-  instance
- methods, the class of the object referenced by the
-  run-time
- value of 
- `o`
-  participates because a
-  subclass
- may override a specific method already declared in a
-  parent
- class so that this overriding method is invoked. (The
-  overriding
- method may or may not choose to further invoke the
-  original
- overridden 
- `m`
-  method.)
- The 
- `instanceof`
-  operator ( 
- [§15.20.2](jls-15.html#jls-15.20.2)
- ).
-  An
- expression whose type is a reference type may be tested
-  using
- `instanceof`
-  to find out whether the class of the
-  object
- referenced by the run-time value of the expression may be converted to some other reference
-  type.
- Casting ( 
- [§15.16](jls-15.html#jls-15.16)
- ). The class of the
-  object
- referenced by the run-time value of the operand expression
-  might
- not be compatible with the type specified by the
-  cast
- operator. For reference types, this may require a run-time
-  check
- that throws an exception if the class of the referenced
-  object,
- as determined at run time, cannot be converted to the target
-  type.
- Assignment to an array component of reference
-  type
- ( 
- [§10.5](jls-10.html#jls-10.5)
- , 
- [§15.13](jls-15.html#jls-15.13)
- ,
- [§15.26.1](jls-15.html#jls-15.26.1)
- ). The type-checking rules
-  allow
- the array type S 
- `[]`
-  to be treated as a subtype
-  of
- T 
- `[]`
-  if S is a subtype of T, but this requires
-  a
- run-time check for assignment to an array component, similar
-  to
- the check performed for a
-  cast.
- Exception handling ( 
- [§14.20](jls-14.html#jls-14.20)
- ). An
-  exception
- is caught by a 
- `catch`
-  clause only if the class of the
-  thrown
- exception object is an 
- `instanceof`
-  the type of the
-  formal
- parameter of the 
- `catch`
-  clause.

Situations where the class of an object is not statically known maylead to run-time type errors.

In addition, there are situations where the statically known type maynot be accurate at run time. Such situations can arise in a programthat gives rise to compile-time unchecked warnings. Such warnings aregiven in response to operations that cannot be statically guaranteedto be safe, and cannot immediately be subjected to dynamic checkingbecause they involve non-reifiable types ( [§4.7](jls-4.html#jls-4.7)).As a result, dynamic checks later in the course of program executionmay detect inconsistencies and result in run-time type errors.

A run-time type error can occur only in these situations:

- In a cast, when the actual class of the object referenced by
-  the
- value of the operand expression is not compatible with
-  the
- target type specified by the cast
-  operator
- ( 
- [§5.5](jls-5.html#jls-5.5)
- , 
- [§15.16](jls-15.html#jls-15.16)
- );
-  in
- this case a 
- `ClassCastException`
-  is
-  thrown.
- In an automatically
-  generated
- cast introduced to ensure the validity of an operation on
-  a
- non-reifiable type ( 
- [§4.7](jls-4.html#jls-4.7)
- ).
- In an assignment to an array component of reference type,
-  when
- the actual class of the object referenced by the value to
-  be
- assigned is not compatible with the actual run-time
-  component
- type of the array ( 
- [§10.5](jls-10.html#jls-10.5)
- ,
- [§15.13](jls-15.html#jls-15.13)
- , 
- [§15.26.1](jls-15.html#jls-15.26.1)
- );
-  in
- this case an 
- `ArrayStoreException`
-  is
-  thrown.
- When an exception is not caught by any 
- `catch`
-  clause of a 
- `try`
- 
- statement ( 
- [§14.20](jls-14.html#jls-14.20)
- ); in this case the
-  thread
- of control that encountered the exception first attempts to invoke an uncaught
-  exception
- handler ( 
- [§11.3](jls-11.html#jls-11.3)
- ) and
-  then
- terminates.

## 15.6. Normal and Abrupt Completion of Evaluation

Every expression has a normal mode of evaluation in which certaincomputational steps are carried out. The following sections describethe normal mode of evaluation for each kind of expression.

If all the steps are carried out without an exception being thrown,the expression is said to completenormally.

If, however, evaluation of an expression throws an exception, then theexpression is said to complete abruptly. Anabrupt completion always has an associated reason, which is always a`throw` with a given value.

Run-time exceptions are thrown by the predefined operators asfollows:

- A class instance creation
-  expression
- ( 
- [§15.9.4](jls-15.html#jls-15.9.4)
- ), array creation
-  expression
- ( 
- [§15.10.2](jls-15.html#jls-15.10.2)
- ), method reference
-  expression
- ( 
- [§15.13.3](jls-15.html#jls-15.13.3)
- ), array initializer
-  expression
- ( 
- [§10.6](jls-10.html#jls-10.6)
- ), string concatenation
-  operator
- expression ( 
- [§15.18.1](jls-15.html#jls-15.18.1)
- ), or lambda
-  expression
- ( 
- [§15.27.4](jls-15.html#jls-15.27.4)
- ) throws an 
- `OutOfMemoryError`
-  if there
-  is
- insufficient memory
-  available.
- An array creation expression ( 
- [§15.10.2](jls-15.html#jls-15.10.2)
- )
- throws a 
- `NegativeArraySizeException`
-  if the value of
-  any
- dimension expression is less than
-  zero.
- An array access expression ( 
- [§15.10.4](jls-15.html#jls-15.10.4)
- )
- throws a 
- `NullPointerException`
-  if the value of the array reference expression
-  is
- `null`
- .
- An array access expression ( 
- [§15.10.4](jls-15.html#jls-15.10.4)
- )
- throws an 
- `ArrayIndexOutOfBoundsException`
-  if the value of the array index expression
-  is
- negative or greater than or equal to the 
- `length`
-  of
-  the
- array.
- A field access expression ( 
- [§15.11](jls-15.html#jls-15.11)
- ) throws
-  a
- `NullPointerException`
-  if the value of the object reference expression
-  is
- `null`
- .
- A method invocation expression ( 
- [§15.12](jls-15.html#jls-15.12)
- )
- that invokes an instance method throws a 
- `NullPointerException`
-  if the
-  target
- reference is 
- `null`
- .
- A cast expression ( 
- [§15.16](jls-15.html#jls-15.16)
- ) throws a 
- `ClassCastException`
- 
- if a cast is found to be impermissible at run
-  time.
- An integer division ( 
- [§15.17.2](jls-15.html#jls-15.17.2)
- ) or
-  integer
- remainder ( 
- [§15.17.3](jls-15.html#jls-15.17.3)
- ) operator throws
-  an
- `ArithmeticException`
-  if the value of the right-hand
-  operand
- expression is
-  zero.
- An assignment to an array component of reference
-  type
- ( 
- [§15.26.1](jls-15.html#jls-15.26.1)
- ), a method invocation
-  expression
- ( 
- [§15.12](jls-15.html#jls-15.12)
- ), or a prefix or postfix
-  increment
- ( 
- [§15.14.2](jls-15.html#jls-15.14.2)
- , 
- [§15.15.1](jls-15.html#jls-15.15.1)
- )
- or decrement operator ( 
- [§15.14.3](jls-15.html#jls-15.14.3)
- ,
- [§15.15.2](jls-15.html#jls-15.15.2)
- ) may all throw an 
- `OutOfMemoryError`
-  as
-  a
- result of boxing
-  conversion
- ( 
- [§5.1.7](jls-5.html#jls-5.1.7)
- ).
- An assignment to an array component of reference
-  type
- ( 
- [§15.26.1](jls-15.html#jls-15.26.1)
- ) throws an 
- `ArrayStoreException`
-  when the
-  value
- to be assigned is not compatible with the component type of
-  the
- array ( 
- [§10.5](jls-10.html#jls-10.5)
- ).
- A switch expression ( 
- [§15.28](jls-15.html#jls-15.28)
- ) throws
-  an
- `IncompatibleClassChangeError`
-  if no switch label matches the value of the
-  selector
- expression.

A method invocation expression can also result in an exception beingthrown if an exception occurs that causes execution of the method bodyto complete abruptly.

A class instance creation expression can also result in an exceptionbeing thrown if an exception occurs that causes execution of theconstructor to complete abruptly.

Various linkage and virtual machine errors may also occur during theevaluation of an expression. By their nature, such errors aredifficult to predict and difficult to handle.

If an exception occurs, then evaluation of one or more expressions maybe terminated before all steps of their normal mode of evaluation arecomplete; such expressions are said to complete abruptly.

If evaluation of an expression requires evaluation of a subexpression,then abrupt completion of the subexpression always causes theimmediate abrupt completion of the expression itself, with the samereason, and all succeeding steps in the normal mode of evaluation arenot performed.

The terms "complete normally" and "complete abruptly" are also appliedto the execution of statements ( [§14.1](jls-14.html#jls-14.1)). Astatement may complete abruptly for a variety of reasons, not justbecause an exception is thrown.

## 15.7. Evaluation Order

TheJava programming language guarantees that the operands of operators appear to beevaluated in a specific evaluation order, namely,from left to right.

It is recommended that code not rely crucially onthis specification. Code is usually clearer when each expressioncontains at most one side effect, as its outermost operation, and whencode does not depend on exactly which exception arises as aconsequence of the left-to-right evaluation of expressions.

### 15.7.1. Evaluate Left-Hand Operand First

The left-hand operand of abinary operator appears to be fully evaluated before any part of theright-hand operand is evaluated.

If the operator is acompound-assignment operator ( [§15.26.2](jls-15.html#jls-15.26.2)), thenevaluation of the left-hand operand includes both remembering thevariable that the left-hand operand denotes and fetching and savingthat variable's value for use in the implied binaryoperation.

If evaluation of theleft-hand operand of a binary operator completes abruptly, no part ofthe right-hand operand appears to have been evaluated.

Example 15.7.1-1. Left-Hand Operand Is Evaluated First

In the following program, the `*` operatorhas a left-hand operand that contains an assignment to a variable anda right-hand operand that contains a reference to the samevariable. The value produced by the reference will reflect the factthat the assignment occurred first.

```
class Test1 {
    public static void main(String[] args) {
        int i = 2;
        int j = (i=3) * i;
        System.out.println(j);
    }
}

```

This program produces the output:

```
9

```

It is not permitted for evaluation of the `*`operator to produce `6` insteadof `9`.

Example 15.7.1-2. Implicit Left-Hand Operand In Operator Of Compound Assigment

In the following program, the two assignmentstatements both fetch and remember the value of the left-hand operand,which is `9`, before the right-hand operand of theaddition operator is evaluated, at which point the variable is setto `3`.

```
class Test2 {
    public static void main(String[] args) {
        int a = 9;
        a += (a = 3);  // first example
        System.out.println(a);
        int b = 9;
        b = b + (b = 3);  // second example
        System.out.println(b);
    }
}

```

This program produces the output:

```
12
12

```

It is not permitted for either assignment (compoundfor `a`, simple for `b`) to producethe result `6`.

See also the example in[§15.26.2](jls-15.html#jls-15.26.2).

Example 15.7.1-3. Abrupt Completion of Evaluation of the Left-Hand Operand

```
class Test3 {
    public static void main(String[] args) {
        int j = 1;
        try {
            int i = forgetIt() / (j = 2);
        } catch (Exception e) {
            System.out.println(e);
            System.out.println("Now j = " + j);
        }
    }
    static int forgetIt() throws Exception {
        throw new Exception("I'm outta here!");
    }
}

```

This program produces the output:

```
java.lang.Exception: I'm outta here!
Now j = 1

```

That is, the left-handoperand `forgetIt()` of the operator `/` throwsan exception before the right-hand operand is evaluated and itsembedded assignment of `2` to `j`occurs.

### 15.7.2. Evaluate Operands before Operation

TheJava programming language guarantees that every operand of an operator (except theconditional operators `&&`, `||`, and `? :`) appears to befully evaluated before any part of the operation itself isperformed.

If thebinary operator is an integer division `/`( [§15.17.2](jls-15.html#jls-15.17.2)) or integer remainder `%`( [§15.17.3](jls-15.html#jls-15.17.3)), then its execution may raise an`ArithmeticException`, but this exception is thrown only after bothoperands of the binary operator have been evaluated and only if theseevaluations completed normally.

Example 15.7.2-1. Evaluation of Operands Before Operation

```
class Test {
    public static void main(String[] args) {
        int divisor = 0;
        try {
            int i = 1 / (divisor * loseBig());
        } catch (Exception e) {
            System.out.println(e);
        }
    }
    static int loseBig() throws Exception {
        throw new Exception("Shuffle off to Buffalo!");
    }
}

```

This program produces the output:

```
java.lang.Exception: Shuffle off to Buffalo!

```

and not:

```
java.lang.ArithmeticException: / by zero

```

since no part of the division operation, includingsignaling of a divide-by-zero exception, may appear to occur beforethe invocation of `loseBig` completes, even thoughthe implementation may be able to detect or infer that the divisionoperation would certainly result in a divide-by-zero exception.

### 15.7.3. Evaluation Respects Parentheses and Precedence

TheJava programming language respects the order of evaluation indicated explicitly byparentheses and implicitly by operator precedence.

An implementation of the Java programming language may not takeadvantage of algebraic identities such as the associative law torewrite expressions into a more convenient computational order unlessit can be proven that the replacement expression is equivalent invalue and in its observable side effects, even in the presence ofmultiple threads of execution (using the thread execution model in[§17 ( )](jls-17.html)), for all possible computational values thatmight be involved.

In thecase of floating-point calculations, this rule applies also forinfinity and not-a-number (NaN) values.

For example, `!(x<y)` may not berewritten as `x>=y`, because these expressionshave different values if either `x`or `y` is NaN or both are NaN.

Specifically, floating-point calculations thatappear to be mathematically associative are unlikely to becomputationally associative. Such computations must not be naivelyreordered.

For example, it is not correct for a Java compilerto rewrite `4.0*x*0.5` as `2.0*x`;while roundoff happens not to be an issue here, there are large valuesof `x` for which the first expression producesinfinity (because of overflow) but the second expression produces afinite result.

So, for example, the test program:

```
class Test {
    public static void main(String[] args) {
        double d = 8E307;
        System.out.println(4.0 * d * 0.5);
        System.out.println(2.0 * d);
    }
}

```

prints:

```
Infinity
1.6E308

```

because the first expression overflows and thesecond does not.

In contrast, integeraddition and multiplication are provablyassociative in the Java programming language.

For example `a+b+c`,where `a`, `b`,and `c` are local variables (this simplifyingassumption avoids issues involving multiple threadsand `volatile` variables), will always produce thesame answer whether evaluated as `(a+b)+c`or `a+(b+c)`; if theexpression `b+c` occurs nearby in the code, a smartJava compiler may be able to use this common subexpression.

### 15.7.4. Argument Lists are Evaluated Left-to-Right

In a method or constructorinvocation or class instance creation expression, argument expressionsmay appear within the parentheses, separated by commas. Each argumentexpression appears to be fully evaluated before any part of anyargument expression to its right.

If evaluation of an argumentexpression completes abruptly, no part of any argument expression toits right appears to have been evaluated.

Example 15.7.4-1. Evaluation Order At Method Invocation

```
class Test1 {
    public static void main(String[] args) {
        String s = "going, ";
        print3(s, s, s = "gone");
    }
    static void print3(String a, String b, String c) {
        System.out.println(a + b + c);
    }
}

```

This program produces the output:

```
going, going, gone

```

because the assignment of the string" `gone`" to `s` occurs after thefirst two arguments to `print3` have beenevaluated.

Example 15.7.4-2. Abrupt Completion of Argument Expression

```
class Test2 {
    static int id;
    public static void main(String[] args) {
        try {
            test(id = 1, oops(), id = 3);
        } catch (Exception e) {
            System.out.println(e + ", id=" + id);
        }
    }
    static int test(int a, int b, int c) {
        return a + b + c;
    }
    static int oops() throws Exception {
        throw new Exception("oops");
    }
}

```

This program produces the output:

```
java.lang.Exception: oops, id=1

```

because the assignment of `3`to `id` is not executed.

### 15.7.5. Evaluation Order for Other Expressions

The order of evaluation forsome expressions is not completely covered by these general rules,because these expressions may raise exceptional conditions at timesthat must be specified. See the detailed explanations of evaluationorder for the following kinds of expressions:

- class instance creation expressions ( 
- [§15.9.4](jls-15.html#jls-15.9.4)
- )
- array creation expressions ( 
- [§15.10.2](jls-15.html#jls-15.10.2)
- )
- array access expressions ( 
- [§15.10.4](jls-15.html#jls-15.10.4)
- )
- method invocation expressions ( 
- [§15.12.4](jls-15.html#jls-15.12.4)
- )
- method reference expressions ( 
- [§15.13.3](jls-15.html#jls-15.13.3)
- )
- assignments involving array
-  components
- ( 
- [§15.26](jls-15.html#jls-15.26)
- )
- lambda expressions ( 
- [§15.27.4](jls-15.html#jls-15.27.4)
- )

## 15.8. Primary Expressions

Primary expressions includemost of the simplest kinds of expressions, from which all others areconstructed: literals, object creations, field accesses, methodinvocations, method references, and array accesses. A parenthesizedexpression is also treated syntactically as a primaryexpression.

Primary:

[PrimaryNoNewArray](jls-15.html#jls-PrimaryNoNewArray)

[ArrayCreationExpression](jls-15.html#jls-ArrayCreationExpression)

PrimaryNoNewArray:

[Literal](jls-3.html#jls-Literal)

[ClassLiteral](jls-15.html#jls-ClassLiteral)

`this`

[TypeName](jls-6.html#jls-TypeName) `.` `this`

`(` [Expression](jls-15.html#jls-Expression) `)`

[ClassInstanceCreationExpression](jls-15.html#jls-ClassInstanceCreationExpression)

[FieldAccess](jls-15.html#jls-FieldAccess)

[ArrayAccess](jls-15.html#jls-ArrayAccess)

[MethodInvocation](jls-15.html#jls-MethodInvocation)

[MethodReference](jls-15.html#jls-MethodReference)

This part of thegrammar of the Java programming language is unusual, in two ways. First, one mightexpect simple names, such as names of local variables and methodparameters, to be primary expressions. For technical reasons, namesare grouped together with primary expressions a little later whenpostfix expressions are introduced( [§15.14](jls-15.html#jls-15.14)).

The technicalreasons have to do with allowing left-to-right parsing of Javaprograms with only one-token lookahead. Consider theexpressions `(z[3])`and `(z[])`. The first is a parenthesized arrayaccess ( [§15.10.3](jls-15.html#jls-15.10.3)) and the second is the start of acast ( [§15.16](jls-15.html#jls-15.16)). At the point that the look-aheadsymbol is `[`, a left-to-right parse will have reducedthe `z` to the nonterminalName. In the context of a cast we prefer not tohave to reduce the name to a Primary, butif Name were one of the alternatives forPrimary, then we could not tell whether to do the reduction (thatis, we could not determine whether the current situation would turnout to be a parenthesized array access or a cast) without lookingahead two tokens, to the token following the `[`. The grammarpresented here avoids the problem by keeping Nameand Primary separate and allowing either in certain other syntaxrules (thosefor ClassInstanceCreationExpression,MethodInvocation, ArrayAccess,and PostfixExpression, thoughnot FieldAccess because it uses an identifier directly). This strategy effectively defersthe question of whether a Name should be treatedas a Primary until more context can be examined.

The second unusualfeature avoids a potential grammatical ambiguity in the expression" `new int[3][3]`" which in Java always means a singlecreation of a multidimensional array, but which, without appropriategrammatical finesse, might also be interpreted as meaning the same as" `(new int[3])[3]`".

This ambiguity iseliminated by splitting the expected definition of Primary intoPrimary and PrimaryNoNewArray. (This may becompared to the splitting of Statementinto Statementand StatementNoShortIf( [§14.5](jls-14.html#jls-14.5)) to avoid the "dangling else"problem.)

### 15.8.1. Lexical Literals

A literal ( [§3.10](jls-3.html#jls-3.10)) denotes a fixed, unchangingvalue.

The following production from[§3.10](jls-3.html#jls-3.10) is shown here for convenience:

Literal:

[IntegerLiteral](jls-3.html#jls-IntegerLiteral)

[FloatingPointLiteral](jls-3.html#jls-FloatingPointLiteral)

[BooleanLiteral](jls-3.html#jls-BooleanLiteral)

[CharacterLiteral](jls-3.html#jls-CharacterLiteral)

[StringLiteral](jls-3.html#jls-StringLiteral)

[TextBlock](jls-3.html#jls-TextBlock)

[NullLiteral](jls-3.html#jls-NullLiteral)

The type of a literal is determined as follows:

- The type of an integer literal ( [§3.10.1](jls-3.html#jls-3.10.1 "3.10.1. Integer Literals"))
that ends with `L` or `l` (ell) is `long`
( [§4.2.1](jls-4.html#jls-4.2.1 "4.2.1. Integral Types and Values")).

The type of any other integer literal is `int`( [§4.2.1](jls-4.html#jls-4.2.1)).

- The type of a floating-point literal ( [§3.10.2](jls-3.html#jls-3.10.2 "3.10.2. Floating-Point Literals"))
that ends with `F` or `f`
is `float` ( [§4.2.3](jls-4.html#jls-4.2.3 "4.2.3. Floating-Point Types and Values")).

The type of any other floating-point literal is `double`( [§4.2.3](jls-4.html#jls-4.2.3)).

- The type of a boolean literal ( 
- [§3.10.3](jls-3.html#jls-3.10.3)
- )
- is 
- `boolean`
-  ( 
- [§4.2.5](jls-4.html#jls-4.2.5)
- ).
- The type of a character literal ( 
- [§3.10.4](jls-3.html#jls-3.10.4)
- )
- is 
- `char`
-  ( 
- [§4.2.1](jls-4.html#jls-4.2.1)
- ).
- The type of a string literal ( 
- [§3.10.5](jls-3.html#jls-3.10.5)
- )
- or a text block ( 
- [§3.10.6](jls-3.html#jls-3.10.6)
- ) is 
- `String`
- 
- ( 
- [§4.3.3](jls-4.html#jls-4.3.3)
- ).
- The type of the null literal 
- `null`
-  ( 
- [§3.10.8](jls-3.html#jls-3.10.8)
- )
- is the null type ( 
- [§4.1](jls-4.html#jls-4.1)
- ); its value is
-  the
- null
-  reference.

Evaluation of a lexical literal always completes normally.

### 15.8.2. Class Literals

A class literal is an expression consisting ofthe name of a class, interface, array type, or primitive type, or thepseudo-type `void`, followed by a ' `.`' and the token `class`.

ClassLiteral:

[TypeName](jls-6.html#jls-TypeName) { `[` `]`} `.` `class`

[NumericType](jls-4.html#jls-NumericType) { `[` `]`} `.` `class`

`boolean` { `[` `]`} `.` `class`

`void` `.` `class`

The TypeName must denote a class or interface that isaccessible ( [§6.6](jls-6.html#jls-6.6)). It is a compile-time error ifthe TypeName denotes a class or interface that is notaccessible, or denotes a type variable.

The type of C `.` `class`, where C is the name of a class,interface, or array type ( [§4.3](jls-4.html#jls-4.3)), is`Class` `<` C `>`.

The type of p `.` `class`, where p is thename of a primitive type ( [§4.2](jls-4.html#jls-4.2)), is`Class` `<` B `>`, where B is thetype of an expression of type p after boxing conversion( [§5.1.7](jls-5.html#jls-5.1.7)).

The type of `void` `.` `class` ( [§8.4.5](jls-8.html#jls-8.4.5)) is`Class` `<` `Void` `>`.

A class literal evaluates to the `Class` object for the named class,interface, array type, or primitive type (or for `void`),as defined by the defining class loader ( [§12.2](jls-12.html#jls-12.2))of the class of the current instance.

### 15.8.3. `this`

The keyword `this` may be used as an expression in the followingcontexts:

- in the body of an instance method of a
-  class
- ( 
- [§8.4.3.2](jls-8.html#jls-8.4.3.2)
- )
- in the body of a constructor of a
-  class
- ( 
- [§8.8.7](jls-8.html#jls-8.8.7)
- )
- in an instance initializer of a
-  class
- ( 
- [§8.6](jls-8.html#jls-8.6)
- )
- in the initializer of an instance variable of a
-  class
- ( 
- [§8.3.2](jls-8.html#jls-8.3.2)
- )
- in the body of an instance method of an
-  interface,
- that is, a default method or a non- 
- `static`
-  
- `private`
- 
- interface method ( 
- [§9.4](jls-9.html#jls-9.4)
- )

When used as an expression, the keyword `this` denotes a valuethat is a reference either to the object for which the instance methodwas invoked ( [§15.12](jls-15.html#jls-15.12)), or to theobject being constructed. The value denoted by `this` in a lambda body( [§15.27.2](jls-15.html#jls-15.27.2)) is the same as the value denoted by`this` in the surrounding context.

The keyword `this` is also used in explicitconstructor invocation statements ( [§8.8.7.1](jls-8.html#jls-8.8.7.1)), andto denote the receiver parameter of a method or constructor ( [§8.4](jls-8.html#jls-8.4)).

It is a compile-time error if a `this` expression occurs in astatic context ( [§8.1.3](jls-8.html#jls-8.1.3)).

Let C by the innermost enclosing class or interface declaration ofa `this` expression. If C is generic, with type parametersF1,...,Fn, the type of `this` is C `<` F1,...,Fn `>`.Otherwise, the type of `this` is C.

At run time, the class of the actual object referred to may be Cor a subclass of C ( [§8.1.5](jls-8.html#jls-8.1.5).

Example 15.8.3-1. The this Expression

```
class IntVector {
    int[] v;
    boolean equals(IntVector other) {
        if (this == other)
            return true;
        if (v.length != other.v.length)
            return false;
        for (int i = 0; i < v.length; i++) {
            if (v[i] != other.v[i]) return false;
        }
        return true;
    }
}

```

Here, the class `IntVector`implements a method `equals`, which compares twovectors. If the other vector is the same vector object as the one forwhich the `equals` method was invoked, then the checkcan skip the length and value comparisons. The `equals`method implements this check by comparing the reference to the otherobject to `this`.

### 15.8.4. Qualified `this`

Any lexically enclosing instance ( [§8.1.3](jls-8.html#jls-8.1.3)) can bereferred to by explicitly qualifying the keyword `this`.

Let n be an integer such that TypeName denotes the n'thlexically enclosing class or interface declaration of the class orinterface whose declaration immediately encloses the qualified `this`expression.

The value of a qualified `this` expression TypeName `.` `this`is the n'th lexically enclosing instance of `this`.

If TypeName denotes a generic class, with type parametersF1,...,Fn, the type of the qualified `this` expression isTypeName `<` F1,...,Fn `>`. Otherwise, the type of thequalified `this` expression is TypeName.

It is a compile-time error if a qualified `this` expression occurs in astatic context ( [§8.1.3](jls-8.html#jls-8.1.3)).

It is a compile-time error if the class or interface whose declarationimmediately encloses a qualified `this` expression is not an innerclass of TypeName or TypeName itself.

### 15.8.5. Parenthesized Expressions

A parenthesized expression is a primary expression whose type is thetype of the contained expression and whose value at run time is thevalue of the contained expression. If the contained expression denotesa variable then the parenthesized expression also denotes thatvariable.

The use of parentheses affects only the order ofevaluation, except for a corner casewhereby `(-2147483648)`and `(-9223372036854775808L)` are legalbut `-(2147483648)`and `-(9223372036854775808L)` are illegal.

This is because the decimal literals`2147483648` and`9223372036854775808L` are allowed only as anoperand of the unary minus operator ( [§3.10.1](jls-3.html#jls-3.10.1)).

In particular, the presence or absence of parentheses around anexpression does not affect whether a variable is definitely assigned,definitely assigned when `true`, definitely assigned when `false`,definitely unassigned, definitely unassigned when `true`, ordefinitely unassigned when `false` ( [§16 ( )](jls-16.html)).

If a parenthesized expression appears in a context of a particularkind with target type T ( [§5 ( )](jls-5.html)), its containedexpression similarly appears in a context of the same kind with targettype T.

If the contained expression is a poly expression( [§15.2](jls-15.html#jls-15.2)), the parenthesized expression is also apoly expression. Otherwise, it is a standalone expression.

A poly parenthesized expression is compatible with a target type T ifits contained expression is compatible with T.

## 15.9. Class Instance Creation  Expressions

A class instance creation expression is used to create new objects thatare instances of classes.

ClassInstanceCreationExpression:

[UnqualifiedClassInstanceCreationExpression](jls-15.html#jls-UnqualifiedClassInstanceCreationExpression)

[ExpressionName](jls-6.html#jls-ExpressionName) `.` [UnqualifiedClassInstanceCreationExpression](jls-15.html#jls-UnqualifiedClassInstanceCreationExpression)

[Primary](jls-15.html#jls-Primary) `.` [UnqualifiedClassInstanceCreationExpression](jls-15.html#jls-UnqualifiedClassInstanceCreationExpression)

UnqualifiedClassInstanceCreationExpression:

`new` \[ [TypeArguments](jls-4.html#jls-TypeArguments)\]

[ClassOrInterfaceTypeToInstantiate](jls-15.html#jls-ClassOrInterfaceTypeToInstantiate) `(` \[ [ArgumentList](jls-15.html#jls-ArgumentList)\] `)` \[ [ClassBody](jls-8.html#jls-ClassBody)\]

ClassOrInterfaceTypeToInstantiate:

{ [Annotation](jls-9.html#jls-Annotation)} [Identifier](jls-3.html#jls-Identifier){ `.` { [Annotation](jls-9.html#jls-Annotation)} [Identifier](jls-3.html#jls-Identifier)}

\[ [TypeArgumentsOrDiamond](jls-15.html#jls-TypeArgumentsOrDiamond)\]

TypeArgumentsOrDiamond:

[TypeArguments](jls-4.html#jls-TypeArguments)

`<>`

The following production from[§15.12](jls-15.html#jls-15.12) is shown here for convenience:

ArgumentList:

[Expression](jls-15.html#jls-Expression) { `,` [Expression](jls-15.html#jls-Expression)}

A class instancecreation expression specifies a class to be instantiated, possiblyfollowed by type arguments ( [§4.5.1](jls-4.html#jls-4.5.1)) ora diamond ( `<>`) if the class beinginstantiated is generic ( [§8.1.2](jls-8.html#jls-8.1.2)), followed by (apossibly empty) list of actual value arguments to theconstructor.

If the typeargument list to the class is empty — the diamond form `<>` —the type arguments of the class are inferred. It is legal, thoughstrongly discouraged as a matter of style, to have white space betweenthe " `<`" and " `>`" of a diamond.

If theconstructor is generic ( [§8.8.4](jls-8.html#jls-8.8.4)), the typearguments to the constructor may similarly either be inferred orpassed explicitly. If passed explicitly, the type arguments to theconstructor immediately follow the keyword `new`.

It is acompile-time error if a class instance creation expression providestype arguments to a constructor but uses the diamond form for typearguments to the class.

This rule is introduced because inference of ageneric class's type arguments may influence the constraints on ageneric constructor's type arguments.

IfTypeArguments is present immediately after `new`, or immediatelybefore `(`, then it is a compile-time error if any of the typearguments are wildcards ( [§4.5.1](jls-4.html#jls-4.5.1)).

Theexception types that a class instance creation expression can throware specified in [§11.2.1](jls-11.html#jls-11.2.1).

Class instance creationexpressions have two forms:

- _Unqualified class instance creation_
_expressions_ begin with the keyword `new`.

An unqualified class instance creation expression may be used tocreate an instance of a class, regardless of whether the classis a top level ( [§7.6](jls-7.html#jls-7.6)), member( [§8.5](jls-8.html#jls-8.5), [§9.5](jls-9.html#jls-9.5)), local( [§14.3](jls-14.html#jls-14.3)), or anonymous class( [§15.9.5](jls-15.html#jls-15.9.5)).

- _Qualified class instance creation_
_expressions_ begin with a _Primary_ expression or an
_ExpressionName_.

A qualified class instance creation expression enables thecreation of instances of inner member classes and theiranonymous subclasses.

Both unqualified and qualifiedclass instance creation expressions may optionally end with a classbody. Such a class instance creation expression declaresan anonymous class ( [§15.9.5](jls-15.html#jls-15.9.5))and creates an instance of it.

A class instance creation expression is a poly expression( [§15.2](jls-15.html#jls-15.2)) if it uses the diamond form for typearguments to the class, and it appears in an assignment context or aninvocation context ( [§5.2](jls-5.html#jls-5.2), [§5.3](jls-5.html#jls-5.3)).Otherwise, it is a standalone expression.

We say that a classis instantiated when an instance of the class iscreated by a class instance creation expression. Class instantiationinvolves determining the class to be instantiated( [§15.9.1](jls-15.html#jls-15.9.1)), the enclosing instances (if any) ofthe newly created instance ( [§15.9.2](jls-15.html#jls-15.9.2)), and theconstructor to be invoked to create the new instance( [§15.9.3](jls-15.html#jls-15.9.3)).

### 15.9.1. Determining the Class being Instantiated

If ClassOrInterfaceTypeToInstantiate ends with TypeArguments(rather than `<>`), then ClassOrInterfaceTypeToInstantiate mustdenote a well-formed parameterized type ( [§4.5](jls-4.html#jls-4.5)),or a compile-time error occurs.

If ClassOrInterfaceTypeToInstantiate ends with `<>`, but theclass or interface denoted by the Identifier inClassOrInterfaceTypeToInstantiate is not generic, then acompile-time error occurs.

If the class instance creation expression ends in a class body, thenthe class being instantiated is an anonymous class. Then:

- If the class instance creation expression is unqualified, then:

The Identifier in ClassOrInterfaceTypeToInstantiate mustdenote either a class that is accessible,freely extensible ( [§8.1.1.2](jls-8.html#jls-8.1.1.2)), and not anenum class, or an interface that is accessible and freelyextensible ( [§9.1.1.4](jls-9.html#jls-9.1.1.4)). Otherwise, acompile-time error occurs.

If the Identifier in ClassOrInterfaceTypeToInstantiatedenotes a class, C, then an anonymous direct subclass of Cis declared. If TypeArguments is present, then C has typearguments given by TypeArguments; if `<>` is present,then C will have its type arguments inferred in[§15.9.3](jls-15.html#jls-15.9.3); otherwise, C has no typearguments. The body of the subclass is the ClassBody givenin the class instance creation expression. The class beinginstantiated is the anonymous subclass.

If the Identifier in ClassOrInterfaceTypeToInstantiatedenotes an interface, I, then an anonymous direct subclass of`Object` that implements I is declared. If TypeArguments ispresent, then I has type arguments given by TypeArguments;if `<>` is present, then I will have its type argumentsinferred in [§15.9.3](jls-15.html#jls-15.9.3); otherwise, I has notype arguments. The body of the subclass is the ClassBodygiven in the class instance creation expression. The classbeing instantiated is the anonymous subclass.

- If the class instance creation expression is qualified, then:

The Identifier in ClassOrInterfaceTypeToInstantiate mustunambiguously denote an inner class that is accessible,freely extensible, not an enum class,and a member of the compile-time type of the Primaryexpression or the ExpressionName.Otherwise, a compile-time error occurs.

Let the Identifier in ClassOrInterfaceTypeToInstantiatedenote a class, C. An anonymous direct subclass of C isdeclared. If TypeArguments is present, then C has typearguments given by TypeArguments; if `<>` is present,then C will have its type arguments inferred in[§15.9.3](jls-15.html#jls-15.9.3); otherwise, C has no typearguments. The body of the subclass is the ClassBody givenin the class instance creation expression. The class beinginstantiated is the anonymous subclass.

If a class instance creation expression does not declare an anonymousclass, then:

- If the class instance creation expression is unqualified, then:

The Identifier in ClassOrInterfaceTypeToInstantiate mustdenote a class that is accessible, non- `abstract`, and not anenum class. Otherwise, a compile-time error occurs.

The class being instantiated is specified by the Identifier inClassOrInterfaceTypeToInstantiate. If TypeArguments ispresent, then the class has type arguments given byTypeArguments; if `<>` is present, then the class willhave its type arguments inferred in [§15.9.3](jls-15.html#jls-15.9.3);otherwise, the class has no type arguments.

- If the class instance creation expression is qualified, then:

The ClassOrInterfaceTypeToInstantiate must unambiguously denotean inner class that is accessible, non- `abstract`, not an enumclass, and a member of the compile-time type of the Primaryexpression or the ExpressionName.

The class being instantiated is specified by the Identifier inClassOrInterfaceTypeToInstantiate. If TypeArguments ispresent, then the class has type arguments given byTypeArguments; if `<>` is present, then the class willhave its type arguments inferred in [§15.9.3](jls-15.html#jls-15.9.3);otherwise, the class has no type arguments.

### 15.9.2. Determining Enclosing Instances

Let C be the class being instantiated, and let `i` be the instancebeing created. If C is an inner class, then `i` may havean immediately enclosing instance( [§8.1.3](jls-8.html#jls-8.1.3)), determined as follows:

- If C is an anonymous class,
-  then:
- If the class instance creation expression occurs in a
-  static
- context, then 
- `i`
-  has no immediately enclosing
-  instance.
- Otherwise, the immediately enclosing instance of 
- `i`
-  is
- `this`
- .
- If C is an inner local class,
-  then:
- If C occurs in a static context, then 
- `i`
-  has
-  no
- immediately enclosing
-  instance.
- Otherwise, if the class instance creation expression
-  occurs
- in a static context, then a compile-time
-  error
- occurs.
- Otherwise, let O be the immediately enclosing class
-  or
- interface declaration of C, and let U be the
-  immediately
- enclosing class or interface declaration of
-  the
- class instance creation
-  expression.

If U is not an inner class of O or O itself,then a compile-time error occurs.

Let n be an integer such that O is the n'th lexicallyenclosing class or interface declaration of U.

The immediately enclosing instance of `i` is the n'thlexically enclosing instance of `this`.

- If C is an inner member class,
-  then:
- If the class instance creation expression is
-  unqualified,
- then:
- If the class instance creation expression occurs in
-  a
- static context, then a compile-time error
-  occurs.
- Otherwise, if C is not a member of any class
-  whose
- declaration lexically encloses the class instance
-  creation
- expression, then a compile-time error
-  occurs.
- Otherwise, let O be the innermost enclosing
-  class
- declaration of which C is a member, and let U be
-  the
- immediately enclosing class or interface declaration of
-  the
- class instance creation
-  expression.

If U is not an inner class of O or O itself,then a compile-time error occurs.

Let n be an integer such that O is the n'thlexically enclosing class or interface declaration of U

The immediately enclosing instance of `i` is then'th lexically enclosing instance of `this`.

- If the class instance creation expression is qualified, then
the immediately enclosing instance of `i` is the object that
is the value of the _Primary_ expression or the
_ExpressionName_.

If C is an anonymous class, and its direct superclass S is aninner class, then `i` may have an immediately enclosinginstance with respect to S, determined as follows:

- If S is an inner local class,
-  then:
- If S occurs in a static context, then 
- `i`
-  has
-  no
- immediately enclosing instance with respect to
-  S.
- Otherwise, if the class instance creation expression
-  occurs
- in a static context, then a compile-time error
-  occurs.
- Otherwise, let O be the immediately enclosing
-  class
- or interface declaration of S, and let U be
-  the
- immediately enclosing class or interface
-  declaration
- of the class instance creation
-  expression.

If U is not an inner class of O or O itself,then a compile-time error occurs.

Let n be an integer such that O is the n'thlexically enclosing class or interface declaration of U.

The immediately enclosing instance of `i` with respect toS is the n'th lexically enclosing instance of `this`.

- If S is an inner member class,
-  then:
- If the class instance creation expression is unqualified,
-  then:
- If the class instance creation expression occurs in
-  a
- static context, then a compile-time error
-  occurs.
- Otherwise, if S is not a member of any class
-  whose
- declaration encloses the class instance creation
-  expression,
- then a compile-time error
-  occurs.
- Otherwise, let O be the innermost enclosing class
-  declaration
- of which S is a member, and let U be the
-  immediately
- enclosing class or interface declaration of
-  the
- class instance creation
-  expression.

If U is not an inner class of O or O itself,then a compile-time error occurs.

Let n be an integer such that O is the n'thlexically enclosing class or interface declaration of U.

The immediately enclosing instance of `i` with respect to Sis the n'th lexically enclosing instance of `this`.

- Otherwise, a compile-time error
-  occurs.
- If the class instance creation expression is qualified,
-  then
- the immediately enclosing instance of 
- `i`
-  with respect
-  to
- S is the object that is the value of the 
- Primary
- 
- expression or the 
- ExpressionName
- .

### 15.9.3. Choosing the Constructor and its Arguments

Let C be the class being instantiated. To create an instance of C,`i`, a constructor of C is chosen at compile time by the followingrules.

First, the actual arguments to the constructor invocation aredetermined:

- If C is an anonymous class with direct superclass
-  S,
- then:
- If S is not an inner class, or if S is a local
-  class
- that occurs in a static context, then the arguments to
-  the
- constructor are the arguments in the argument list of
-  the
- class instance creation expression, if any, in the
-  order
- they appear in the
-  expression.
- Otherwise, the first argument to the constructor is
-  the
- immediately enclosing instance of 
- `i`
-  with respect to
-  S
- ( 
- [§15.9.2](jls-15.html#jls-15.9.2)
- ), and the subsequent
-  arguments
- to the constructor are the arguments in the argument list
-  of
- the class instance creation expression, if any, in the
-  order
- they appear in the class instance
-  creation
- expression.
- If C is a local class or a 
- `private`
-  inner member class,
-  then
- the arguments to the constructor are the arguments in
-  the
- argument list of the class instance creation expression, if
-  any,
- in the order they appear in the class instance
-  creation
- expression.
- If C is a non- 
- `private`
-  inner member class, then the
-  first
- argument to the constructor is the immediately
-  enclosing
- instance of 
- `i`
- 
- ( 
- [§8.8.1](jls-8.html#jls-8.8.1)
- , 
- [§15.9.2](jls-15.html#jls-15.9.2)
- ),
-  and
- the subsequent arguments to its constructor are the arguments
-  in
- the argument list of the class instance creation expression,
-  if
- any, in the order they appear in the class instance
-  creation
- expression.
- Otherwise, the arguments to the constructor are the arguments
-  in
- the argument list of the class instance creation expression,
-  if
- any, in the order they appear in the
-  expression.

Second, a constructor of C and corresponding `throws` clause andreturn type are determined:

- If the class instance creation expression does not use 
- `<>`
- ,
- then:
- If C is not an anonymous class,
-  then:

Let T be the type denoted by C followed by any classtype arguments in the expression. The process specified in[§15.12.2](jls-15.html#jls-15.12.2), modified to handleconstructors, is used to choose one of the constructors ofT and determine its `throws` clause.

If there is no unique most-specific constructor in T thatis both applicable and accessible ( [§6.6](jls-6.html#jls-6.6)),then a compile-time error occurs (as in method invocations).

Otherwise, the return type corresponding to the chosenconstructor is T.

- If C is an anonymous class, then:

The process specified in [§15.12.2](jls-15.html#jls-15.12.2),modified to handle constructors, is used to choose one ofthe constructors of the direct superclass type of C anddetermine its `throws` clause.

If there is no unique most-specific constructor in thedirect superclass type of C that is both applicable andaccessible, then a compile-time error occurs (as in methodinvocations).

Otherwise, C's anonymous constructor is chosen as theconstructor of C ( [§15.9.5.1](jls-15.html#jls-15.9.5.1)). Itsbody consists of an explicit constructor invocation( [§8.8.7.1](jls-8.html#jls-8.8.7.1)) of the constructor chosen inthe direct superclass type of C.

The `throws` clause of the chosen constructor includes theexceptions in the `throws` clause of the constructor chosenin the direct superclass type of C.

The return type corresponding to the chosen constructor isthe anonymous class type.

- If the class instance creation expression uses `<>`, then:

If C is not an anonymous class, let D be the same as C. IfC is an anonymous class, let D be the superclass orsuperinterface of C named by the class instance creationexpression.

If D is a class, let `c1`, ..., `cn` be the constructors of classD. If D is an interface, let `c1`, ..., `cn` be a singleton list(n = 1) containing the zero-argument constructor of theclass `Object`.

A list of methods `m1`, ..., `mn` is defined for the purpose ofoverload resolution and type argument inference. For all j(1 ≤j≤n), `mj` is defined in terms of `cj`as follows:

- A substitution θ `j` is first defined to instantiate the
types in `cj`.

Let F1, ..., Fp be the type parameters of D, and letG1, ..., Gq be the type parameters (if any) of `cj`.Let X1, ..., Xp and Y1, ..., Yq be type variables with distinctnames that are not in scope in the body of D.

θ `j` is `[F1:=X1, ..., Fp:=Xp,
G1:=Y1, ..., Gq:=Yq]`.

- The type parameters of 
- `mj`
-  are X1, ..., Xp, Y1, ...,
-  Yq.
- The bound of each type parameter, if any, is θ 
- `j`
-  applied
-  to
- the corresponding type parameter bound in D or 
- `cj`
- .
- The return type of 
- `mj`
-  is θ 
- `j`
-  applied
-  to
- D 
- `<`
-  F1, ..., Fp 
- `>`
- .
- The (possibly empty) list of argument types of 
- `mj`
-  is
- θ 
- `j`
-  applied to the argument types of 
- `cj`
- .
- The (possibly empty) list of thrown types of 
- `mj`
-  is
- θ 
- `j`
-  applied to the thrown types of 
- `cj`
- .
- The modifiers of 
- `mj`
-  are those of 
- `cj`
- .
- The name of 
- `mj`
-  is 
- `#m`
- , an
-  automatically
- generated name that is distinct from all constructor
-  and
- method names in D and is shared by 
- `m1`
- , ..., 
- `mn`
- .
- The body of 
- `mj`
-  is
-  irrelevant.

To choose a constructor, we temporarily consider `m1`, ..., `mn` tobe members of D. One of `m1`, ..., `mn` is chosen, as determinedby the class instance creation expression's argumentexpressions, using the process specified in [§15.12.2](jls-15.html#jls-15.12.2).

If there is no unique most specific method that is bothapplicable and accessible, then a compile-time error occurs.

Otherwise, where `mj` is the chosen method:

- If C is not an anonymous class, then `cj` is chosen as the
constructor of C.

The `throws` clause of the chosen constructor is the same asthe `throws` clause determined for `mj`.

The return type corresponding to the chosen constructor isthe return type determined for `mj` ( [§15.12.2.6](jls-15.html#jls-15.12.2.6)).

- If C is an anonymous class, then C's anonymous
constructor is chosen as the constructor of C. Its body
consists of an explicit constructor invocation
( [§8.8.7.1](jls-8.html#jls-8.8.7.1 "8.8.7.1. Explicit Constructor Invocations")) of `cj`.

The `throws` clause of the chosen constructor includes theexceptions in the `throws` clause determined for `mj`.

The return type corresponding to the chosen constructor isthe anonymous class type.

If the class instance creation expression is a poly expression,then its compatibility with a target type is as determined by[§18.5.2.1](jls-18.html#jls-18.5.2.1), using `mj` as the selectedmethod `m`.

Testing for compatibility with a target type may occur multipletimes before making a final determination of the class instancecreation expression's target type and the return typecorresponding to the chosen constructor. For example, anenclosing method invocation expression may require testing theclass instance creation expression for compatibility withdifferent methods' formal parameter types.

If C is an anonymous class, then its direct superclass type ordirect superinterface type is the return type determined for `mj`( [§15.12.2.6](jls-15.html#jls-15.12.2.6)).

It is a compile-time error if the direct superclass type ordirect superinterface type, or any subexpression therein("subexpression" includes type arguments of parameterized types,bounds of wildcard type arguments, and element types of array types,but excludes bounds of type variables), has one of the followingforms:

- A type variable that was not declared as a type
-  parameter
- (such as a type variable produced by capture
-  conversion).
- An intersection
-  type.
- A class or interface type, where the class or
-  interface
- declaration is not accessible from the class or interface
-  in
- which the class instance creation expression
-  appears.

It is a compile-time error if an argument to a class instance creationexpression is not compatible with its target type, as derived from theinvocation type ( [§15.12.2.6](jls-15.html#jls-15.12.2.6)).

If the compile-time declaration is applicable by variable arityinvocation ( [§15.12.2.4](jls-15.html#jls-15.12.2.4)), then where the lastformal parameter type of the invocation type of the constructor isFn `[]`, it is a compile-time error if the type which is theerasure of Fn is not accessible at the point of invocation.

The type of the class instance creation expression is the return typecorresponding to the chosen constructor, as defined above.

### 15.9.4. Run-Time Evaluation of Class Instance Creation Expressions

At run time, evaluation of a class instance creation expression isas follows.

First, if the class instance creation expression is a qualified classinstance creation expression, the qualifying primary expression isevaluated. If the qualifying expression evaluates to `null`, a `NullPointerException`is raised, and the class instance creation expression completesabruptly. If the qualifying expression completes abruptly, the classinstance creation expression completes abruptly for the samereason.

Next, space is allocated for the new class instance. If there isinsufficient space to allocate the object, evaluation of the classinstance creation expression completes abruptly by throwing an`OutOfMemoryError`.

The new object contains new instances of all the fields declared inthe specified class and all its superclasses. As each new fieldinstance is created, it is initialized to its default value( [§4.12.5](jls-4.html#jls-4.12.5)).

Next, the actual arguments to the constructor are evaluated,left-to-right. If any of the argument evaluations completes abruptly,any argument expressions to its right are not evaluated, and the classinstance creation expression completes abruptly for the samereason.

Next, the selected constructor of the specified class is invoked. Thisresults in invoking at least one constructor for each superclass ofthe class. This process can be directed by explicit constructorinvocation statements ( [§8.8.7.1](jls-8.html#jls-8.8.7.1)) and is specifiedin detail in [§12.5](jls-12.html#jls-12.5).

The value of a class instance creation expression is a reference to thenewly created object of the specified class. Every time the expressionis evaluated, a fresh object is created.

Example 15.9.4-1. Evaluation Order and Out-Of-Memory Detection

If evaluation of a class instance creationexpression finds there is insufficient memory to perform the creationoperation, then an `OutOfMemoryError` is thrown. This check occurs before anyargument expressions are evaluated.

So, for example, the test program:

```
class List {
    int value;
    List next;
    static List head = new List(0);
    List(int n) { value = n; next = head; head = this; }
}
class Test {
    public static void main(String[] args) {
        int id = 0, oldid = 0;
        try {
            for (;;) {
                ++id;
                new List(oldid = id);
            }
        } catch (Error e) {
            List.head = null;
            System.out.println(e.getClass() + ", " + (oldid==id));
        }
    }
}

```

prints:

```
class java.lang.OutOfMemoryError, false

```

because the out-of-memory condition is detectedbefore the argument expression `oldid = id` isevaluated.

Compare this to the treatment of array creationexpressions, for which the out-of-memory condition is detected afterevaluation of the dimension expressions ( [§15.10.2](jls-15.html#jls-15.10.2)).

### 15.9.5. Anonymous Class Declarations

An anonymous class is implicitly declared by a class instance creationexpression or by an enum constant that ends with a class body( [§8.9.1](jls-8.html#jls-8.9.1)).

An anonymous class is never `abstract` ( [§8.1.1.1](jls-8.html#jls-8.1.1.1)).

An anonymous class is never `sealed` ( [§8.1.1.2](jls-8.html#jls-8.1.1.2)),and thus has no permitted direct subclasses ( [§8.1.6](jls-8.html#jls-8.1.6)).

An anonymous class declared by a class instance creation expression isnever `final` ( [§8.1.1.2](jls-8.html#jls-8.1.1.2)).

An anonymous class declared by an enum constant is always `final`.

An anonymous class being non- `final` is relevant incasting, in particular the narrowing reference conversion allowed forthe cast operator ( [§5.5](jls-5.html#jls-5.5)). On the other hand, itis not relevant to subclassing, because it is impossible to declare asubclass of an anonymous class (an anonymous class cannot be named byan `extends` clause) despite the anonymous class being non- `final`.

An anonymous class is always an inner class ( [§8.1.3](jls-8.html#jls-8.1.3)).

Like a local class or interface ( [§14.3](jls-14.html#jls-14.3)),an anonymous class is not a member of any package, class, or interface( [§7.1](jls-7.html#jls-7.1), [§8.5](jls-8.html#jls-8.5)).

The direct superclass type or direct superinterface type of ananonymous class declared by a class instance creation expressionis given by the expression ( [§15.9.1](jls-15.html#jls-15.9.1)),with type arguments inferred as necessary while choosing aconstructor ( [§15.9.3](jls-15.html#jls-15.9.3)). If a direct superinterfacetype is given, the direct superclass type is `Object`.

The direct superclass type of an anonymous class declared by anenum constant is the type of the declaring enum class.

The ClassBody of the class instance creation expression or enumconstant declares fields ( [§8.3](jls-8.html#jls-8.3)), methods ( [§8.4](jls-8.html#jls-8.4)), member classes ( [§8.5](jls-8.html#jls-8.5)),member interfaces ( [§9.1.1.3](jls-9.html#jls-9.1.1.3)), instanceinitializers ( [§8.6](jls-8.html#jls-8.6)), and static initializers( [§8.7](jls-8.html#jls-8.7)) of the anonymous class. The constructor ofan anonymous class is always implicit ( [§15.9.5.1](jls-15.html#jls-15.9.5.1)).

If a class instance creation expression with a ClassBodyuses a diamond ( `<>`) for the type arguments of the classto be instantiated, then for all non- `private` methods declared in theClassBody, it is as if the method declaration is annotatedwith `@Override` ( [§9.6.4.4](jls-9.html#jls-9.6.4.4)).

When `<>` is used, the inferred type arguments may not be asanticipated by the programmer. Consequently, the supertype of theanonymous class may not be as anticipated, and methods declared in theanonymous class may not override supertype methods asintended. Treating such methods as if annotated with `@Override` (ifthey are not explicitly annotated with `@Override`) helps avoidsilently incorrect programs.

#### 15.9.5.1. Anonymous Constructors

An anonymous class cannot have an explicitly declaredconstructor. Instead, an anonymous constructor is implicitly declaredfor an anonymous class. The form of the anonymous constructor for ananonymous class C with direct superclass S is as follows:

- If S is not an inner class, or if S is a local class that
occurs in a static context, then the anonymous constructor has
one formal parameter for each actual argument to the class
instance creation expression or enum constant that declares C.

The actual arguments to the class instance creation expressionor enum constant are used to determine a constructor `x` of S,as specified in [§15.9.3](jls-15.html#jls-15.9.3). The type ofeach formal parameter of the anonymous constructor is madeidentical to the corresponding formal parameter of `x`.

The anonymous constructor body consists of an explicit constructorinvocation ( [§8.8.7.1](jls-8.html#jls-8.8.7.1)) of the form`super(...)`, where the actual arguments are theformal parameters of the anonymous constructor, in the order theywere declared. The superclass constructor to be invoked is `x`.

- Otherwise, the first formal parameter of the anonymous constructor
represents the value of the immediately enclosing instance of
`i` with respect to S ( [§15.9.2](jls-15.html#jls-15.9.2 "15.9.2. Determining Enclosing Instances")). The type
of this parameter is the class type that immediately encloses
the declaration of S.

The anonymous constructor has an additional formal parameter foreach actual argument to the class instance creation expression thatdeclared the anonymous class. The n'th formal parametercorresponds to the n-1'th actual argument.

The actual arguments to the class instance creation expressionare used to determine a constructor `x` of S, as specified in[§15.9.3](jls-15.html#jls-15.9.3). The type of each formal parameterof the anonymous constructor is made identical to thecorresponding formal parameter of `x`.

The anonymous constructor body consists of an explicit constructorinvocation of the form `o.super(...)`,where `o` is the first formal parameter of theanonymous constructor, and the actual arguments are the subsequentformal parameters of the constructor, in the order they weredeclared. The superclass constructor to be invoked is `x`.

In all cases, the `throws` clause of an anonymous constructor lists allthe checked exceptions thrown by the explicit constructor invocationstatement contained in the anonymous constructor, as specified in[§15.9.3](jls-15.html#jls-15.9.3), and all checked exceptions thrown byany instance initializers or instance variable initializers of theanonymous class.

Note that it is possible for the signature of the anonymousconstructor to refer to an inaccessible type (for example, if such atype occurred in the signature of the superclass constructor `x`).This does not, in itself, cause any errors at either compile-timeor run-time.

## 15.10. Array Creation and Access Expressions

### 15.10.1. Array Creation Expressions

An arraycreation expression is used to create new arrays ( [§10 ( )](jls-10.html)).

ArrayCreationExpression:

[ArrayCreationExpressionWithoutInitializer](jls-15.html#jls-ArrayCreationExpressionWithoutInitializer)

[ArrayCreationExpressionWithInitializer](jls-15.html#jls-ArrayCreationExpressionWithInitializer)

ArrayCreationExpressionWithoutInitializer:

`new` [PrimitiveType](jls-4.html#jls-PrimitiveType) [DimExprs](jls-15.html#jls-DimExprs) \[ [Dims](jls-4.html#jls-Dims)\]

`new` [ClassOrInterfaceType](jls-4.html#jls-ClassOrInterfaceType) [DimExprs](jls-15.html#jls-DimExprs) \[ [Dims](jls-4.html#jls-Dims)\]

ArrayCreationExpressionWithInitializer:

`new` [PrimitiveType](jls-4.html#jls-PrimitiveType) [Dims](jls-4.html#jls-Dims) [ArrayInitializer](jls-10.html#jls-ArrayInitializer)

`new` [ClassOrInterfaceType](jls-4.html#jls-ClassOrInterfaceType) [Dims](jls-4.html#jls-Dims) [ArrayInitializer](jls-10.html#jls-ArrayInitializer)

DimExprs:

[DimExpr](jls-15.html#jls-DimExpr) { [DimExpr](jls-15.html#jls-DimExpr)}

DimExpr:

{ [Annotation](jls-9.html#jls-Annotation)} `[` [Expression](jls-15.html#jls-Expression) `]`

The following production from[§4.3](jls-4.html#jls-4.3) is shown here for convenience:

Dims:

{ [Annotation](jls-9.html#jls-Annotation)} `[` `]` {{ [Annotation](jls-9.html#jls-Annotation)} `[` `]`}

Anarray creation expression creates an object that is a new array whoseelements are of the type specified bythe PrimitiveTypeor ClassOrInterfaceType.

It is acompile-time error if the ClassOrInterfaceTypedoes not denote a reifiable type( [§4.7](jls-4.html#jls-4.7)). Otherwise,the ClassOrInterfaceType may name any namedreference type, even an `abstract` class type( [§8.1.1.1](jls-8.html#jls-8.1.1.1)) or an interface type.

The rules above imply that the element type in anarray creation expression cannot be a parameterized type, unless alltype arguments to the parameterized type are unboundedwildcards.

The type ofeach dimension expression within a DimExpr mustbe a type that is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to anintegral type, or a compile-time error occurs.

Eachdimension expression undergoes unary numeric promotion( [§5.6](jls-5.html#jls-5.6)). The promoted type must be `int`, or acompile-time error occurs.

The typeof the array creation expression is an array type that can denoted bya copy of the array creation expression from which the `new` keywordand every DimExpr expression and arrayinitializer have been deleted.

For example, the type of the creationexpression:

```
new double[3][3][]

```

is:

```
double[][][]

```

### 15.10.2. Run-Time Evaluation of Array Creation Expressions

At runtime, evaluation of an array creation expression behaves asfollows:

- If there are no dimension expressions, then there must be
-  an
- array initializer. A newly allocated array will be
-  initialized
- with the values provided by the array initializer as
-  described
- in 
- [§10.6](jls-10.html#jls-10.6)
- . The value of the
-  array
- initializer becomes the value of the array
-  creation
- expression.
- Otherwise, there is no array initializer,
-  and:
- First, the dimension expressions are
-  evaluated,
- left-to-right. If any of the expression
-  evaluations
- completes abruptly, the expressions to the right of it
-  are
- not
-  evaluated.
- Next, the values of the dimension expressions
-  are
- checked. If the value of any 
- DimExpr
- 
- expression is less than zero, then
-  a
- `NegativeArraySizeException`
-  is
-  thrown.
- Next, space is allocated for the new array. If there
-  is
- insufficient space to allocate the array, evaluation of
-  the
- array creation expression completes abruptly by throwing
-  an
- `OutOfMemoryError`
- .
- Then, if a single 
- DimExpr
-  appears,
-  a
- one-dimensional array is created of the specified
-  length,
- and each component of the array is initialized to
-  its
- default value ( 
- [§4.12.5](jls-4.html#jls-4.12.5)
- ).
- Otherwise, if 
- n__DimExpr
- 
- expressions appear, then array creation effectively
-  executes
- a set of nested loops of depth 
- n
-  
- `-1`
- 
- to create the implied arrays of
-  arrays.

A multidimensional array need not have arrays of the samelength at each level.

Example 15.10.2-1. Array Creation Evaluation

In an array creation expression with one or moredimension expressions, each dimension expression is fully evaluatedbefore any part of any dimension expression to its right. Thus:

```
class Test1 {
    public static void main(String[] args) {
        int     i  = 4;
        int[][] ia = new int[i][i=3];
        System.out.println(
            "[" + ia.length + "," + ia[0].length + "]");
    }
}

```

prints:

```
[4,3]

```

because the first dimension is calculatedas `4` before the second dimension expressionsets `i` to `3`.

If evaluation of a dimension expression completesabruptly, no part of any dimension expression to its right will appearto have been evaluated. Thus:

```
class Test2 {
    public static void main(String[] args) {
        int[][] a = { { 00, 01 }, { 10, 11 } };
        int i = 99;
        try {
            a[val()][i = 1]++;
        } catch (Exception e) {
            System.out.println(e + ", i=" + i);
        }
    }
    static int val() throws Exception {
        throw new Exception("unimplemented");
    }
}

```

prints:

```
java.lang.Exception: unimplemented, i=99

```

because the embedded assignment thatsets `i` to `1` is neverexecuted.

Example 15.10.2-2. Multi-Dimensional Array Creation

The declaration:

```
float[][] matrix = new float[3][3];

```

is equivalent in behavior to:

```
float[][] matrix = new float[3][];
for (int d = 0; d < matrix.length; d++)
    matrix[d] = new float[3];

```

and:

```
Age[][][][][] Aquarius = new Age[6][10][8][12][];

```

is equivalent to:

```
Age[][][][][] Aquarius = new Age[6][][][][];
for (int d1 = 0; d1 < Aquarius.length; d1++) {
    Aquarius[d1] = new Age[10][][][];
    for (int d2 = 0; d2 < Aquarius[d1].length; d2++) {
        Aquarius[d1][d2] = new Age[8][][];
        for (int d3 = 0; d3 < Aquarius[d1][d2].length; d3++) {
            Aquarius[d1][d2][d3] = new Age[12][];
        }
    }
}

```

with `d`, `d1`,`d2`, and `d3` replaced by namesthat are not already locally declared. Thus, a single `new` expressionactually creates one array of length 6, 6 arrays of length 10, 6x10 =60 arrays of length 8, and 6x10x8 = 480 arrays of length 12. Thisexample leaves the fifth dimension, which would be arrays containingthe actual array elements (references to `Age`objects), initialized only to null references. These arrays can befilled in later by other code, such as:

```
Age[] Hair = { new Age("quartz"), new Age("topaz") };
Aquarius[1][9][6][9] = Hair;

```

A triangular matrix may be created by:

```
float[][] triang = new float[100][];
for (int i = 0; i < triang.length; i++)
    triang[i] = new float[i+1];

```

Ifevaluation of an array creation expression finds there is insufficientmemory to perform the creation operation, then an `OutOfMemoryError` isthrown. If the arraycreation expression does not have an array initializer, then thischeck occurs only after evaluation of all dimension expressions hascompleted normally. If the array creation expression does have anarray initializer, then an `OutOfMemoryError` can occur when an object ofreference type is allocated during evaluation of a variableinitializer expression, or when space is allocated for an array tohold the values of a (possibly nested) array initializer.

Example 15.10.2-3. OutOfMemoryError and Dimension Expression Evaluation

```
class Test3 {
    public static void main(String[] args) {
        int len = 0, oldlen = 0;
        Object[] a = new Object[0];
        try {
            for (;;) {
                ++len;
                Object[] temp = new Object[oldlen = len];
                temp[0] = a;
                a = temp;
            }
        } catch (Error e) {
            System.out.println(e + ", " + (oldlen==len));
        }
    }
}

```

This program produces the output:

```
java.lang.OutOfMemoryError, true

```

because the out-of-memory condition is detectedafter the dimension expression `oldlen = len` isevaluated.

Compare this to class instance creation expressions( [§15.9](jls-15.html#jls-15.9)), which detect the out-of-memory conditionbefore evaluating argument expressions( [§15.9.4](jls-15.html#jls-15.9.4)).

### 15.10.3. Array Access Expressions

An arrayaccess expression refers to a variable that is a component of anarray.

ArrayAccess:

[ExpressionName](jls-6.html#jls-ExpressionName) `[` [Expression](jls-15.html#jls-Expression) `]`

[PrimaryNoNewArray](jls-15.html#jls-PrimaryNoNewArray) `[` [Expression](jls-15.html#jls-Expression) `]`

[ArrayCreationExpressionWithInitializer](jls-15.html#jls-ArrayCreationExpressionWithInitializer) `[` [Expression](jls-15.html#jls-Expression) `]`

An arrayaccess expression contains two subexpressions, the arrayreference expression (before the left bracket) andthe index expression (within thebrackets).

Note that the array reference expression may be a name or any primaryexpression that is not an array creation expression, unless the arraycreation expression has an array initializer ( [§15.10.1](jls-15.html#jls-15.10.1)).

The type ofthe array reference expression must be an array type (call itT `[]`, an array whose components are of type T), or acompile-time error occurs.

The indexexpression undergoes unary numeric promotion( [§5.6](jls-5.html#jls-5.6)). The promoted type must be `int`, or acompile-time error occurs.

The typeof the array access expression is the result of applying captureconversion ( [§5.1.10](jls-5.html#jls-5.1.10)) to T.

Theresult of an array access expression is a variable of type T, namelythe variable within the array selected by the value of the indexexpression.

Thisresulting variable, which is a component of the array, is neverconsidered `final`, even if the array reference expression denoted a`final` variable.

### 15.10.4. Run-Time Evaluation of Array Access Expressions

At runtime, evaluation of an array access expression behaves asfollows:

- First, the array reference expression is evaluated. If
-  this
- evaluation completes abruptly, then the array access
-  completes
- abruptly for the same reason and the index expression is
-  not
- evaluated.
- Otherwise, the index expression is evaluated. If this
-  evaluation
- completes abruptly, then the array access completes abruptly
-  for
- the same
-  reason.
- Otherwise, if the value of the array reference expression
-  is
- `null`
- , then a 
- `NullPointerException`
-  is
-  thrown.
- Otherwise, the value of the array reference expression
-  indeed
- refers to an array. If the value of the index expression is
-  less
- than zero, or greater than or equal to the array's 
- `length`
- ,
- then an 
- `ArrayIndexOutOfBoundsException`
-  is
-  thrown.
- Otherwise, the result of the array access is the variable
-  of
- type T, within the array, selected by the value of the
-  index
- expression.

Example 15.10.4-1. Array Reference Is Evaluated First

In an array access, the expression to the left ofthe brackets appears to be fully evaluated before any part of theexpression within the brackets is evaluated. For example, in the(admittedly monstrous) expression `a[(a=b)[3]]`, theexpression `a` is fully evaluated before theexpression `(a=b)[3]`; this means that the originalvalue of `a` is fetched and remembered while theexpression `(a=b)[3]` is evaluated. This arrayreferenced by the original value of `a` is thensubscripted by a value that is element `3` of anotherarray (possibly the same array) that was referencedby `b` and is now also referencedby `a`.

Thus, the program:

```
class Test1 {
    public static void main(String[] args) {
        int[] a = { 11, 12, 13, 14 };
        int[] b = { 0, 1, 2, 3 };
        System.out.println(a[(a=b)[3]]);
    }
}

```

prints:

```
14

```

because the monstrous expression's value isequivalent to `a[b[3]]` or `a[3]`or `14`.

Example 15.10.4-2. Abrupt Completion of Array Reference Evaluation

If evaluation of the expression to the left of thebrackets completes abruptly, no part of the expression within thebrackets will appear to have been evaluated. Thus, the program:

```
class Test2 {
    public static void main(String[] args) {
        int index = 1;
        try {
            skedaddle()[index=2]++;
        } catch (Exception e) {
            System.out.println(e + ", index=" + index);
        }
    }
    static int[] skedaddle() throws Exception {
        throw new Exception("Ciao");
    }
}

```

prints:

```
java.lang.Exception: Ciao, index=1

```

because the embedded assignmentof `2` to `index` neveroccurs.

Example 15.10.4-3. null Array Reference

If the array reference expression produces `null`instead of a reference to an array, then a `NullPointerException` is thrown at runtime, but only after all parts of the array access expression havebeen evaluated and only if these evaluations completed normally. Thus,the program:

```
class Test3 {
    public static void main(String[] args) {
        int index = 1;
        try {
            nada()[index=2]++;
        } catch (Exception e) {
            System.out.println(e + ", index=" + index);
        }
    }
    static int[] nada() { return null; }
}

```

prints:

```
java.lang.NullPointerException, index=2

```

because the embedded assignmentof `2` to `index` occurs before thecheck for a `null` array reference expression. As a related example,the program:

```
class Test4 {
    public static void main(String[] args) {
        int[] a = null;
        try {
            int i = a[vamoose()];
            System.out.println(i);
        } catch (Exception e) {
            System.out.println(e);
        }
    }
    static int vamoose() throws Exception {
        throw new Exception("Twenty-three skidoo!");
    }
}

```

always prints:

```
java.lang.Exception: Twenty-three skidoo!

```

A `NullPointerException` never occurs, because the index expressionmust be completely evaluated before any further part of the arrayaccess occurs, and that includes the check as to whether the value ofthe array reference expression is `null`.

## 15.11. Field Access Expressions

A field access expression may access a field of an object or array, areference to which is the value of either an expression or the specialkeyword `super`.

FieldAccess:

[Primary](jls-15.html#jls-Primary) `.` [Identifier](jls-3.html#jls-Identifier)

`super` `.` [Identifier](jls-3.html#jls-Identifier)

[TypeName](jls-6.html#jls-TypeName) `.` `super` `.` [Identifier](jls-3.html#jls-Identifier)

The meaning of a field access expression is determined using the samerules as for qualified names ( [§6.5.6.2](jls-6.html#jls-6.5.6.2)), butlimited by the fact that an expression cannot denote a package, classtype, or interface type.

It is also possible to refer to a field of the current instance orcurrent class by using a simple name ( [§6.5.6.1](jls-6.html#jls-6.5.6.1)).

### 15.11.1. Field Access Using a Primary

The type of the Primary must be a reference type T, or acompile-time error occurs.

The meaning of the field access expression is determined as follows:

- If the identifier names several
-  accessible
- ( 
- [§6.6](jls-6.html#jls-6.6)
- ) member fields in type T, then
-  the
- field access is ambiguous and a compile-time
-  error
- occurs.
- If the identifier does not name an accessible member field
-  in
- type T, then the field access is undefined and a
-  compile-time
- error
-  occurs.
- Otherwise, the identifier names a single accessible member
-  field
- in type T, and the type of the field access expression is
-  the
- type of the member field after capture
-  conversion
- ( 
- [§5.1.10](jls-5.html#jls-5.1.10)
- ).

At run time, the result of the field access expression is computed asfollows: (assuming that the program is correct with respectto definite assignment analysis, that is, every blank `final` variable isdefinitely assigned before access)

- If the field is 
- `static`
- :
- The 
- Primary
-  expression is evaluated, and the result
-  is
- discarded. If evaluation of the 
- Primary
-  expression
- completes abruptly, the field access expression
-  completes
- abruptly for the same
-  reason.
- If the field is a non-blank 
- `final`
- 
- field, then the result is the value of the specified
-  class
- variable in the class or interface that is the type of
-  the
- Primary
-  expression.
- If the field is not 
- `final`
- ,

or is a blank `final` and the field access occurs in aclass variable initializer ( [§8.3.2](jls-8.html#jls-8.3.2)) orstatic initializer ( [§8.7](jls-8.html#jls-8.7)),

then the result is a variable, namely, the specified classvariable in the class that is the type of the Primaryexpression.

- If the field is not 
- `static`
- :
- The 
- Primary
-  expression is evaluated. If evaluation of
-  the
- Primary
-  expression completes abruptly, the field
-  access
- expression completes abruptly for the same
-  reason.
- If the value of the 
- Primary
-  is 
- `null`
- , then a 
- `NullPointerException`
-  is
- thrown.
- If the field is a non-blank 
- `final`
- ,
- then the result is the value of
-  the

named member field in type T foundin the object referenced by the value of the Primary.

- If the field is not `final`,

or is a blank `final` and the field access occursin an instance variable initializer ( [§8.3.2](jls-8.html#jls-8.3.2)),instance initializer ( [§8.6](jls-8.html#jls-8.6)), orconstructor ( [§8.8](jls-8.html#jls-8.8)),

then the result is a variable, namely the

named member field in type T foundin the object referenced by the value of the Primary.

Note that only the type of the Primary expression, not the class ofthe actual object referred to at run time, is used in determiningwhich field to use.

Example 15.11.1-1. Static Binding for Field Access

```
class S           { int x = 0; }
class T extends S { int x = 1; }
class Test1 {
    public static void main(String[] args) {
        T t = new T();
        System.out.println("t.x=" + t.x + when("t", t));
        S s = new S();
        System.out.println("s.x=" + s.x + when("s", s));
        s = t;
        System.out.println("s.x=" + s.x + when("s", s));
    }
    static String when(String name, Object t) {
        return " when " + name + " holds a "
                        + t.getClass() + " at run time.";
    }
}

```

This program produces the output:

```
t.x=1 when t holds a class T at run time.
s.x=0 when s holds a class S at run time.
s.x=0 when s holds a class T at run time.

```

The last line shows that, indeed, the field that isaccessed does not depend on the run-time class of the referencedobject; even if `s` holds a reference to an object ofclass `T`, the expression `s.x`refers to the `x` field ofclass `S`, because the type of theexpression `s` is `S`. Objects ofclass `T` contain two fieldsnamed `x`, one for class `T` and onefor its superclass `S`.

This lack of dynamic lookup for field accessesallows programs to be run efficiently with straightforwardimplementations. The power of late binding and overriding isavailable, but only when instance methods are used. Consider the sameexample using instance methods to access the fields:

```
class S           { int x = 0; int z() { return x; } }
class T extends S { int x = 1; int z() { return x; } }
class Test2 {
    public static void main(String[] args) {
        T t = new T();
        System.out.println("t.z()=" + t.z() + when("t", t));
        S s = new S();
        System.out.println("s.z()=" + s.z() + when("s", s));
        s = t;
        System.out.println("s.z()=" + s.z() + when("s", s));
    }
    static String when(String name, Object t) {
        return " when " + name + " holds a "
                        + t.getClass() + " at run time.";
    }
}

```

Now the output is:

```
t.z()=1 when t holds a class T at run time.
s.z()=0 when s holds a class S at run time.
s.z()=1 when s holds a class T at run time.

```

The last line shows that, indeed, the method that isaccessed does depend on the run-time class of thereferenced object; when `s` holds a reference to anobject of class `T`, theexpression `s.z()` refers to the `z`method of class `T`, despite the fact that the typeof the expression `s`is `S`. Method `z` ofclass `T` overrides method `z` ofclass `S`.

Example 15.11.1-2. Receiver Variable Is Irrelevant For static Field Access

The following program demonstrates that a nullreference may be used to access a class ( `static`) variable withoutcausing an exception:

```
class Test3 {
    static String mountain = "Chocorua";
    static Test3 favorite(){
        System.out.print("Mount ");
        return null;
    }
    public static void main(String[] args) {
        System.out.println(favorite().mountain);
    }
}

```

It compiles, executes, and prints:

```
Mount Chocorua

```

Even though the resultof `favorite()` is `null`, a `NullPointerException` is notthrown. That " `Mount `" is printed demonstrates thatthe Primary expression is indeed fully evaluated at run time,despite the fact that only its type, not its value, is used todetermine which field to access (because thefield `mountain` is `static`).

### 15.11.2. Accessing Superclass Members using `super`

The form `super` `.` Identifier refers to the field namedIdentifier of the current object, but with the current objectviewed as an instance of the superclass of the current class.

The form T `.` `super` `.` Identifier refers to the field namedIdentifier of the lexically enclosing instance corresponding to T,but with that instance viewed as an instance of the superclass ofT.

The forms using the keyword `super` may be used in thelocations within a class declaration that allow the keyword `this`as an expression ( [§15.8.3](jls-15.html#jls-15.8.3)).

It is a compile-time error if a field access expression using thekeyword `super` appears in a static context ( [§8.1.3](jls-8.html#jls-8.1.3)).

For a field access expression of the form `super` `.` Identifier:

- It is a compile-time error if the immediately enclosing class or
interface declaration of the field access expression is the class
`Object` or an interface.

For a field access expression of the formT `.` `super` `.` Identifier:

It is a compile-time error if T is the class `Object` or an interface.

Let U be the immediately enclosing class or interface declarationof the field access expression. It is a compile-time error if Uis not an inner class of T or T itself.

Suppose that a field access expression `super` `.` `f` appears withinclass C, and the immediate superclass of C is class S. If `f` inS is accessible from class C ( [§6.6](jls-6.html#jls-6.6)), then`super` `.` `f` is treated as if it had been the expression`this` `.` `f` in the body of class S. Otherwise, a compile-timeerror occurs.

Thus, `super` `.` `f` can access the field `f` thatis accessible in class S, even if that field is hidden by adeclaration of a field `f` in class C.

Suppose that a field access expression T `.` `super` `.` `f` appearswithin class C, and the immediate superclass of the class denoted byT is a class whose fully qualified name is S. If `f` in S isaccessible from C, then T `.` `super` `.` `f` is treated as if ithad been the expression `this` `.` `f` in the body of classS. Otherwise, a compile-time error occurs.

Thus, T `.` `super` `.` `f` can access the field`f` that is accessible in class S, even if that field is hidden by adeclaration of a field `f` in class T.

Example 15.11.2-1. The super Expression

```
interface I           { int x = 0; }
class T1 implements I { int x = 1; }
class T2 extends T1   { int x = 2; }
class T3 extends T2 {
    int x = 3;
    void test() {
        System.out.println("x=\t\t"          + x);
        System.out.println("super.x=\t\t"    + super.x);
        System.out.println("((T2)this).x=\t" + ((T2)this).x);
        System.out.println("((T1)this).x=\t" + ((T1)this).x);
        System.out.println("((I)this).x=\t"  + ((I)this).x);
    }
}
class Test {
    public static void main(String[] args) {
        new T3().test();
    }
}

```

This program produces the output:

```
x=              3
super.x=        2
((T2)this).x=   2
((T1)this).x=   1
((I)this).x=    0

```

Within class `T3`, theexpression `super.x` has the same effectas `((T2)this).x` when `x` haspackage access. Note that `super.x` is not specifiedin terms of a cast, due to difficulties around access to `protected`members of the superclass.

## 15.12. Method Invocation Expressions

A method invocation expression is used to invoke a class or instancemethod.

MethodInvocation:

[MethodName](jls-6.html#jls-MethodName) `(` \[ [ArgumentList](jls-15.html#jls-ArgumentList)\] `)`

[TypeName](jls-6.html#jls-TypeName) `.` \[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier) `(` \[ [ArgumentList](jls-15.html#jls-ArgumentList)\] `)`

[ExpressionName](jls-6.html#jls-ExpressionName) `.` \[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier) `(` \[ [ArgumentList](jls-15.html#jls-ArgumentList)\] `)`

[Primary](jls-15.html#jls-Primary) `.` \[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier) `(` \[ [ArgumentList](jls-15.html#jls-ArgumentList)\] `)`

`super` `.` \[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier) `(` \[ [ArgumentList](jls-15.html#jls-ArgumentList)\] `)`

[TypeName](jls-6.html#jls-TypeName) `.` `super` `.` \[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier) `(` \[ [ArgumentList](jls-15.html#jls-ArgumentList)\] `)`

ArgumentList:

[Expression](jls-15.html#jls-Expression) { `,` [Expression](jls-15.html#jls-Expression)}

Resolving a method name atcompile time is more complicated than resolving a field name becauseof the possibility of method overloading. Invoking a method at run timeis also more complicated than accessing a field because of thepossibility of instance method overriding.

Determining the method thatwill be invoked by a method invocation expression involves severalsteps. The following three sections describe the compile-timeprocessing of a method invocation. The determination of the type ofthe method invocation expression is specified in[§15.12.3](jls-15.html#jls-15.12.3).

Theexception types that a method invocation expression can throw arespecified in [§11.2.1](jls-11.html#jls-11.2.1).

It is a compile-time error if the name to the left of the rightmost" `.`" that occurs before the `(` in aMethodInvocation cannot be classified as aTypeName or an ExpressionName ( [§6.5.2](jls-6.html#jls-6.5.2)).

If TypeArguments is present to the left ofIdentifier, then it is a compile-time error if any of the typearguments are wildcards ( [§4.5.1](jls-4.html#jls-4.5.1)).

A method invocation expression is a poly expression if all of thefollowing are true:

- The invocation appears in an assignment context or an
-  invocation
- context ( 
- [§5.2](jls-5.html#jls-5.2)
- , 
- [§5.3](jls-5.html#jls-5.3)
- ).
- If the invocation is qualified (that is, any
-  form
- of 
- MethodInvocation
-  except for the
-  first),
- then the invocation elides 
- TypeArguments
-  to
- the left of the 
- Identifier
- .
- The method to be invoked, as determined by the
-  following
- subsections, is generic ( 
- [§8.4.4](jls-8.html#jls-8.4.4)
- ) and has
-  a
- return type that mentions at least one of the method's
-  type
- parameters.

Otherwise, themethod invocation expression is a standalone expression.

### 15.12.1. Compile-Time Step 1: Determine Type to Search

The first step in processing a method invocation at compile time is tofigure out the name of the method to be invoked and which type tosearch for definitions of methods of that name.

The name of the method is specified by the MethodName or Identifierwhich immediately precedes the left parenthesis ofthe MethodInvocation.

For the type to search, there are six cases to consider, dependingon the form that precedes the left parenthesis ofthe MethodInvocation:

- If the form is _MethodName_, that is, just an _Identifier_,
then:

If the Identifier appears in the scope of amethod declaration with that name ( [§6.3](jls-6.html#jls-6.3),[§6.4.1](jls-6.html#jls-6.4.1)), then:

- If there is an enclosing class or interface declaration of
which that method is a member, let E be the innermost such
class or interface declaration. The type to search is
the type of E `.` `this` ( [§15.8.4](jls-15.html#jls-15.8.4 "15.8.4. Qualified this")).

This search policy is called the "combrule". It effectively looks for methods in a nested class'ssuperclass hierarchy before looking for methods in anenclosing class and its superclass hierarchy. See[§6.5.7.1](jls-6.html#jls-6.5.7.1) for an example.

- Otherwise, the method declaration may be in
-  scope
- due to one or more single-static-import or
-  static-import-on-demand
- declarations. There is no type to search, as the method to
-  be
- invoked is determined later ( 
- [§15.12.2.1](jls-15.html#jls-15.12.2.1)
- ).
- If the form is 
- TypeName
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- , then the type to search is the (possibly
-  raw)
- type denoted by 
- TypeName
- .
- If the form is 
- ExpressionName
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- , then the type to search is the declared type
-  T
- of the variable denoted by 
- ExpressionName
-  if T is a
-  class
- or interface type, or the upper bound of T if T is
-  a
- type
-  variable.
- If the form is 
- Primary
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- ,
- then let T be the type of the 
- Primary
-  expression. The
-  type
- to search is T if T is a class or interface type, or
-  the
- upper bound of T if T is a type
-  variable.

It is a compile-time error if T is not a reference type.

- If the form is `super` `.`_\[TypeArguments\]__Identifier_,
then the type to search is the direct superclass type of the class
whose declaration contains the method invocation.

Let E be the class or interface declaration immediately enclosingthe method invocation. It is a compile-time error if E is the class`Object` or an interface.

- If the form is 
- TypeName
-  
- `.`
-  
- `super`
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- ,
-  then:
- It is a compile-time error if 
- TypeName
-  denotes neither
-  a
- class nor an
-  interface.
- If 
- TypeName
-  denote a class, C, then the type to
-  search
- is the direct superclass type of
-  C.

It is a compile-time error if C is not a lexicallyenclosing class declaration of themethod invocation, or if C is the class `Object`.

Let E be the class or interface declaration immediatelyenclosing the method invocation. It is a compile-time error ifE is the class `Object`.

- Otherwise, _TypeName_ denotes an interface, I.

Let E be the class or interface declaration immediatelyenclosing the method invocation. It is a compile-time error ifI is not a direct superinterface of E, or if there existssome other direct superclass or direct superinterface of E, J,such that J is a subclass or subinterface of I.

The type to search is the type of I that is a directsuperinterface type of E.

The TypeName `.` `super` syntax is overloaded:traditionally, the TypeName refers to a lexically enclosing classdeclaration, and the target is the superclass of this class, as if theinvocation were an unqualified `super` in the lexically enclosing classdeclaration.

```
class Superclass {
    void foo() { System.out.println("Hi"); }
}

class Subclass1 extends Superclass {
    void foo() { throw new UnsupportedOperationException(); }

    Runnable tweak = new Runnable() {
        void run() {
            Subclass1.super.foo();  // Gets the 'println' behavior
        }
    };
}

```

To support invocation of default methods insuperinterfaces, the TypeName may also refer to a directsuperinterface of the current class or interface, and the target isthat superinterface.

```
interface Superinterface {
    default void foo() { System.out.println("Hi"); }
}

class Subclass2 implements Superinterface {
    void foo() { throw new UnsupportedOperationException(); }

    void tweak() {
        Superinterface.super.foo();  // Gets the 'println' behavior
    }
}

```

No syntax supports a combination of these forms,that is, invoking a superinterface method of a lexically enclosingclass declaration, as if the invocation were of the formInterfaceName `.` `super` in the lexicallyenclosing class declaration.

```
class Subclass3 implements Superinterface {
    void foo() { throw new UnsupportedOperationException(); }

    Runnable tweak = new Runnable() {
        void run() {
            Subclass3.Superinterface.super.foo();  // Illegal
        }
    };
}

```

A workaround is to introduce a `private` method inthe lexically enclosing class declaration, that performs the interface`super` call.

### 15.12.2. Compile-Time Step 2: Determine  Method Signature

The second step searches the type determined in the previous step formember methods. This step uses the name of the methodand the argument expressions to locate methodsthat are both accessibleand applicable, that is, declarations that can becorrectly invoked on the given arguments.

There may be more than one such method, in which casethe most specific one is chosen. The descriptor(signature plus return type) of the most specific method is the oneused at run time to perform the method dispatch.

Certain argument expressions that contain implicitly typed lambdaexpressions ( [§15.27.1](jls-15.html#jls-15.27.1)) or inexact methodreferences ( [§15.13.1](jls-15.html#jls-15.13.1)) are ignored by theapplicability tests, because their meaning cannot be determined untilthe invocation's target type is selected. On the other hand, it isonly argument expressions - not the invocation'starget type - that influence the applicability tests, even if themethod invocation expression is a poly expression.

The process of determining applicability begins by determining thepotentially applicable methods( [§15.12.2.1](jls-15.html#jls-15.12.2.1)). Then, to ensure compatibility withthe Java programming language prior to Java SE 5.0, the process continues in threephases:

- The first phase performs overload resolution without
-  permitting
- boxing or unboxing conversion, or the use of variable
-  arity
- method invocation. If no applicable method is found during
-  this
- phase then processing continues to the second
-  phase.
- This guarantees that any calls that were valid in the Java programming
-  language
- before Java SE 5.0 are not considered ambiguous as the result
-  of
- the introduction of variable arity methods, implicit
-  boxing
- and/or unboxing. However, the declaration of a variable
-  arity
- method ( 
- [§8.4.1](jls-8.html#jls-8.4.1)
- ) can change the
-  method
- chosen for a given method method invocation expression,
-  because
- a variable arity method is treated as a fixed arity method
-  in
- the first phase. For
-  example,
- declaring 
- `m(Object...)`
-  in a class
-  which
- already declares 
- `m(Object)`
- 
- causes 
- `m(Object)`
-  to no longer be chosen
-  for
- some invocation expressions 
- (such
- as 
- `m(null)`
- ),
- as 
- `m(Object[])`
-  is more
-  specific.
- The second phase performs overload resolution while
-  allowing
- boxing and unboxing, but still precludes the use of
-  variable
- arity method invocation. If no applicable method is found
-  during
- this phase then processing continues to the third
-  phase.
- This ensures that a method is never chosen through
-  variable
- arity method invocation if it is applicable through fixed
-  arity
- method
-  invocation.
- The third phase allows overloading to be combined with
-  variable
- arity methods, boxing, and
-  unboxing.

A method is applicable if it is applicable by oneof strict invocation (the first phase, [§15.12.2.2](jls-15.html#jls-15.12.2.2)),loose invocation (the second phase, [§15.12.2.3](jls-15.html#jls-15.12.2.3)),or variable arity invocation (the third phase, [§15.12.2.4](jls-15.html#jls-15.12.2.4)).Deciding whether a method is applicable will, in the case of genericmethods ( [§8.4.4](jls-8.html#jls-8.4.4)), require an analysis of the typearguments. Type arguments may be passed explicitly or implicitly; ifthey are passed implicitly, then bounds of the type arguments must beinferred from the argument expressions( [§18 ( )](jls-18.html)).

If several applicable methods have been identified during one of thethree phases of applicability testing, then the most specific one ischosen, as specified in [§15.12.2.5](jls-15.html#jls-15.12.2.5).

To check for applicability, the types of an invocation's argumentscannot, in general, be inputs to the analysis. This is because:

- The arguments to a method invocation may
-  be
- poly
-  expressions.
- Poly expressions cannot be typed in
-  the
- absence of a target
-  type.
- Overload resolution has to be completed
-  before
- the arguments' target types will be
-  known.

Instead, the input to the applicability check is a list of thearguments themselves. The arguments can bechecked for compatibility with potential target types, even if theultimate types of the arguments are unknown.

Note that overload resolution is independent of a target type. This isfor two reasons:

- First, it makes the user model more
-  accessible
- and less error-prone. The meaning of a method name (i.e.,
-  the
- declaration corresponding to the name) is too fundamental to
-  the
- meaning of a program to depend on subtle contextual hints. 
- (In
- contrast, other poly expressions may have different
-  behavior
- depending on a target type; but the variation in behavior
-  is
- always limited and essentially equivalent, while no
-  such
- guarantees can be made about the behavior of an arbitrary set
-  of
- methods that share a name and
-  arity.)
- Second, it allows other properties - such
-  as
- whether or not the method is a poly
-  expression
- ( 
- [§15.12](jls-15.html#jls-15.12)
- ) or how to categorize a
-  conditional
- expression ( 
- [§15.25](jls-15.html#jls-15.25)
- ) \- to depend on
-  the
- meaning of the method name, even before a target type is
-  known.

Example 15.12.2-1. Method Applicability

```
class Doubler {
            static int two()      { return two(1); }
    private static int two(int i) { return 2*i;    }
}
class Test extends Doubler {
    static long two(long j) { return j+j; }

    public static void main(String[] args) {
        System.out.println(two(3));
        System.out.println(Doubler.two(3)); // compile-time error
    }
}

```

For the method invocation `two(1)`within class `Doubler`, there are two accessiblemethods named `two`, but only the second one isapplicable, and so that is the one invoked at run time.

For the method invocation `two(3)`within class `Test`, there are two applicablemethods, but only the one in class `Test` isaccessible, and so that is the one to be invoked at run time (theargument `3` is converted totype `long`).

For the methodinvocation `Doubler.two(3)`, theclass `Doubler`, not class `Test`,is searched for methods named `two`; the onlyapplicable method is not accessible, and so this method invocationcauses a compile-time error.

Another example is:

```
class ColoredPoint {
    int x, y;
    byte color;
    void setColor(byte color) { this.color = color; }
}
class Test {
    public static void main(String[] args) {
        ColoredPoint cp = new ColoredPoint();
        byte color = 37;
        cp.setColor(color);
        cp.setColor(37);  // compile-time error
    }
}

```

Here, a compile-time error occurs for the secondinvocation of `setColor`, because no applicablemethod can be found at compile time. The type of theliteral `37` is `int`, and `int` cannot be convertedto `byte` by invocation conversion. Assignment conversion, which isused in the initialization of the variable `color`,performs an implicit conversion of the constant from type `int` to`byte`, which is permitted because the value `37` issmall enough to be represented in type `byte`; but such a conversionis not allowed for invocation conversion.

If the method `setColor` had,however, been declared to take an `int` instead of a `byte`, then bothmethod invocations would be correct; the first invocation would beallowed because invocation conversion does permit a wideningconversion from `byte` to `int`. However, a narrowing cast would thenbe required in the body of `setColor`:

```
void setColor(int color) { this.color = (byte)color; }

```

Here is an example of overloadingambiguity. Consider the program:

```
class Point { int x, y; }
class ColoredPoint extends Point { int color; }
class Test {
    static void test(ColoredPoint p, Point q) {
        System.out.println("(ColoredPoint, Point)");
    }
    static void test(Point p, ColoredPoint q) {
        System.out.println("(Point, ColoredPoint)");
    }
    public static void main(String[] args) {
        ColoredPoint cp = new ColoredPoint();
        test(cp, cp);  // compile-time error
    }
}

```

This example produces an error at compile time. Theproblem is that there are two declarations of `test`that are applicable and accessible, and neither is more specific thanthe other. Therefore, the method invocation is ambiguous.

If a third definition of `test`were added:

```
static void test(ColoredPoint p, ColoredPoint q) {
    System.out.println("(ColoredPoint, ColoredPoint)");
}

```

then it would be more specific than the other two,and the method invocation would no longer be ambiguous.

Example 15.12.2-2. Return Type Not Considered During Method Selection

```
class Point { int x, y; }
class ColoredPoint extends Point { int color; }
class Test {
    static int test(ColoredPoint p) {
        return p.color;
    }
    static String test(Point p) {
        return "Point";
    }
    public static void main(String[] args) {
        ColoredPoint cp = new ColoredPoint();
        String s = test(cp);  // compile-time error
    }
}

```

Here, the most specific declaration ofmethod `test` is the one taking a parameter oftype `ColoredPoint`. Because the result type of themethod is `int`, a compile-time error occurs because an `int` cannotbe converted to a `String` by assignment conversion. This exampleshows that the result types of methods do not participate in resolvingoverloaded methods, so that the second `test` method,which returns a `String`, is not chosen, even though it has a resulttype that would allow the example program to compile withouterror.

Example 15.12.2-3. Choosing The Most Specific Method

The most specific method is chosen at compile time;its descriptor determines what method is actually executed at runtime. If a new method is added to a class, then source code that wascompiled with the old definition of the class might not use the newmethod, even if a recompilation would cause this method to bechosen.

So, for example, consider two compilation units, onefor class `Point`:

```
package points;
public class Point {
    public int x, y;
    public Point(int x, int y) { this.x = x; this.y = y; }
    public String toString() { return toString(""); }
    public String toString(String s) {
        return "(" + x + "," + y + s + ")";
    }
}

```

and one forclass `ColoredPoint`:

```
package points;
public class ColoredPoint extends Point {
    public static final int
        RED = 0, GREEN = 1, BLUE = 2;
    public static String[] COLORS =
        { "red", "green", "blue" };

    public byte color;
    public ColoredPoint(int x, int y, int color) {
        super(x, y);
        this.color = (byte)color;
    }

    /** Copy all relevant fields of the argument into
        this ColoredPoint object. */
    public void adopt(Point p) { x = p.x; y = p.y; }

    public String toString() {
        String s = "," + COLORS[color];
        return super.toString(s);
    }
}

```

Now consider a third compilation unit thatuses `ColoredPoint`:

```
import points.*;
class Test {
    public static void main(String[] args) {
        ColoredPoint cp =
            new ColoredPoint(6, 6, ColoredPoint.RED);
        ColoredPoint cp2 =
            new ColoredPoint(3, 3, ColoredPoint.GREEN);
        cp.adopt(cp2);
        System.out.println("cp: " + cp);
    }
}

```

The output is:

```
cp: (3,3,red)

```

The programmer who codedclass `Test` has expected to see theword `green`, because the actual argument,a `ColoredPoint`, has a `color`field, and `color` would seem to be a "relevantfield". (Of course, the documentation for thepackage `points` ought to have been much moreprecise!)

Notice, by the way, that the most specific method(indeed, the only applicable method) for the method invocationof `adopt` has a signature that indicates a method ofone parameter, and the parameter is oftype `Point`. This signature becomes part of thebinary representation of class `Test` produced by theJava compiler and is used by the method invocation at run time.

Suppose the programmer reported this software errorand the maintainer of the `points` package decided,after due deliberation, to correct it by adding a method toclass `ColoredPoint`:

```

public void adopt(ColoredPoint p) {
    adopt((Point)p);
    color = p.color;
}

```

If the programmer then runs the old binary filefor `Test` with the new binary filefor `ColoredPoint`, the output is still:

```
cp: (3,3,red)

```

because the old binary filefor `Test` still has the descriptor "one parameter,whose type is `Point`; `void`" associated with themethod call `cp.adopt(cp2)`. If the source codefor `Test` is recompiled, the Java compiler will thendiscover that there are now two applicable `adopt`methods, and that the signature for the more specific one is "oneparameter, whose type is `ColoredPoint`; `void`";running the program will then produce the desired output:

```
cp: (3,3,green)

```

With forethought about such problems, the maintainerof the `points` package could fixthe `ColoredPoint` class to work with both newlycompiled and old code, by adding defensive code to theold `adopt` method for the sake of old code thatstill invokes it on `ColoredPoint` arguments:

```

public void adopt(Point p) {
    if (p instanceof ColoredPoint)
        color = ((ColoredPoint)p).color;
    x = p.x; y = p.y;
}

```

Ideally, source code should be recompiled whenevercode that it depends on is changed. However, in an environment wheredifferent classes are maintained by different organizations, this isnot always feasible. Defensive programming with careful attention tothe problems of class evolution can make upgraded code much morerobust. See [§13 ( )](jls-13.html) for a detailed discussion ofbinary compatibility and type evolution.

#### 15.12.2.1. Identify Potentially Applicable Methods

The type determined by compile-time step 1 ( [§15.12.1](jls-15.html#jls-15.12.1))is searched for all member methods that are potentially applicable tothis method invocation; members inherited from superclasses andsuperinterfaces are included in this search.

In addition, if the form of the method invocation expression isMethodName \- that is, a single Identifier \- then the search forpotentially applicable methods also examines all member methods thatare imported by single-static-import declarations andstatic-import-on-demand declarations of the compilation unit where themethod invocation occurs ( [§7.5.3](jls-7.html#jls-7.5.3),[§7.5.4](jls-7.html#jls-7.5.4)) and that are not shadowed at the pointwhere the method invocation appears.

A member method is potentially applicable to amethod invocation if and only if all of the following are true:

- The name of the member is identical to the name of the method
-  in
- the method
-  invocation.
- The member is accessible ( 
- [§6.6](jls-6.html#jls-6.6)
- ) to
-  the
- class or interface in which the method invocation
-  appears.

Whether a member method is accessible at amethod invocation depends on the access modifier ( `public`,`protected`, no modifier (package access), or `private`) in themember's declaration, and on the inheritance of the member bythe class or interface determined by compile-time step 1, and onwhere the method invocation appears.

- If the member is a fixed arity method with arity 
- n
- ,
-  the
- arity of the method invocation is equal to 
- n
- , and for
-  all
- i
-  (1 ≤
- i
- ≤
- n
- ), the 
- i
- 'th argument
-  of
- the method invocation is 
- potentially
- 
- compatible
- , as defined below, with the type of
-  the
- i
- 'th parameter of the
-  method.
- If the member is a variable arity method with arity 
- n
- ,
-  then
- for all 
- i
-  (1 ≤
- i
- ≤
- n
- -1), the 
- i
- 'th
- argument of the method invocation is 
- potentially
- 
- compatible
-  with the type of the 
- i
- 'th
-  parameter
- of the method; and, where the _
- n_
- th parameter of the
-  method
- has type T 
- `[]`
- , one of the following is
-  true:
- The arity of the method invocation is equal to 
- n
- -1.
- The arity of the method invocation is equal to 
- n
- ,
-  and
- the _
- n_
- th argument of the method invocation
-  is
- potentially compatible with either T or T 
- `[]`
- .
- The arity of the method invocation is 
- m
- , where 
- m
- 
- \> 
- n
- , and for all 
- i
-  (
- n
- ≤
- i
- ≤
- m
- ), the 
- i
- 'th argument of the method invocation
-  is
- potentially compatible with
-  T.
- If the method invocation includes explicit type arguments,
-  and
- the member is a generic method, then the number of
-  type
- arguments is equal to the number of type parameters of
-  the
- method.

This clause implies that a non-generic methodmay be potentially applicable to an invocation that suppliesexplicit type arguments. Indeed, it may turn out to beapplicable. In such a case, the type arguments will simply beignored.

This rule stems from issues of compatibility andprinciples of substitutability. Since interfaces or superclassesmay be generified independently of their subtypes, we mayoverride a generic method with a non-generic one. However, theoverriding (non-generic) method must be applicable to calls tothe generic method, including calls that explicitly pass typearguments. Otherwise the subtype would not be substitutable forits generified supertype.

If the search does not yield at least one method that is potentiallyapplicable, then a compile-time error occurs.

An expression is potentially compatible with atarget type according to the following rules:

- A lambda expression ( 
- [§15.27](jls-15.html#jls-15.27)
- ) is
-  potentially
- compatible with a functional interface type
-  T
- ( 
- [§9.8](jls-9.html#jls-9.8)
- ) if all of the following
-  are
- true:
- The arity of the function type of T ( 
- [§9.9](jls-9.html#jls-9.9)
- )
- is the same as the arity of the lambda
-  expression.
- If the function type of T has a 
- `void`
-  return, then
-  the
- lambda body is either a statement
-  expression
- ( 
- [§14.8](jls-14.html#jls-14.8)
- ) or a void-compatible
-  block
- ( 
- [§15.27.2](jls-15.html#jls-15.27.2)
- ).
- If the function type of T has a (non- 
- `void`
- ) return
-  type,
- then the lambda body is either an expression or
-  a
- value-compatible block ( 
- [§15.27.2](jls-15.html#jls-15.27.2)
- ).
- A method reference expression ( 
- [§15.13](jls-15.html#jls-15.13)
- )
-  is
- potentially compatible with a functional interface type T
-  if,
- where the arity of the function type of T is 
- n
- ,
-  there
- exists at least one potentially applicable method when the
-  method
- reference expression targets the function type with arity 
- n
- 
- ( 
- [§15.13.1](jls-15.html#jls-15.13.1)
- ), and one of the following
-  is
- true:
- The method reference expression has the form 
- ReferenceType
-  
- `::`
- _
- \[TypeArguments\]_
- Identifier
-  and at
-  least
- one potentially applicable method is either (i) 
- `static`
-  and
- supports arity 
- n
- , or (ii) not 
- `static`
-  and
-  supports
- arity 
- n
- -1.
- The method reference expression has some other form and
-  at
- least one potentially applicable method is not 
- `static`
- .
- A lambda expression or a method reference expression
-  is
- potentially compatible with a type variable if the type
-  variable
- is a type parameter of the candidate
-  method.
- A parenthesized expression ( 
- [§15.8.5](jls-15.html#jls-15.8.5)
- )
-  is
- potentially compatible with a type if its contained
-  expression
- is potentially compatible with that
-  type.
- A conditional expression ( 
- [§15.25](jls-15.html#jls-15.25)
- )
-  is
- potentially compatible with a type if each of its second
-  and
- third operand expressions are potentially compatible with
-  that
- type.
- A switch expression ( 
- [§15.28](jls-15.html#jls-15.28)
- ) is
-  potentially
- compatible with a type if all of its result expressions
-  are
- potentially compatible with that
-  type.
- A class instance creation expression, a method
-  invocation
- expression, or an expression of a standalone
-  form
- ( 
- [§15.2](jls-15.html#jls-15.2)
- ) is potentially compatible with
-  any
- type.

The definition of potential applicability goes beyond a basic aritycheck to also take into account the presence and "shape" of functionalinterface target types. In some cases involving type argumentinference, a lambda expression appearing as a method invocationargument cannot be properly typed until after overloadresolution. These rules allow the form of the lambda expression tostill be taken into account, discarding obviously incorrect targettypes that might otherwise cause ambiguity errors.

#### 15.12.2.2. Phase 1: Identify Matching Arity  Methods Applicable by Strict Invocation

Anargument expression is considered pertinent toapplicability for a potentially applicable method `m`unless it has one of the following forms:

- An implicitly typed lambda
-  expression
- ( 
- [§15.27.1](jls-15.html#jls-15.27.1)
- ).
- An inexact method reference
-  expression
- ( 
- [§15.13.1](jls-15.html#jls-15.13.1)
- ).
- If 
- `m`
-  is a generic method and the method invocation does
-  not
- provide explicit type arguments, an explicitly typed
-  lambda
- expression or an exact method reference expression for which
-  the
- corresponding target type (as derived from the signature of 
- `m`
- )
- is a type parameter of 
- `m`
- .
- An explicitly typed lambda expression whose body is
-  an
- expression that is not pertinent to
-  applicability.
- An explicitly typed lambda expression whose body is a
-  block,
- where at least one result expression is not pertinent
-  to
- applicability.
- A parenthesized expression ( 
- [§15.8.5](jls-15.html#jls-15.8.5)
- )
-  whose
- contained expression is not pertinent to
-  applicability.
- A conditional expression ( 
- [§15.25](jls-15.html#jls-15.25)
- )
-  whose
- second or third operand is not pertinent to
-  applicability.

Let `m` be a potentially applicable method( [§15.12.2.1](jls-15.html#jls-15.12.2.1)) with arity n and formalparameter types F1, ..., Fn, and let `e1`, ..., `en` be the actualargument expressions of the method invocation. Then:

- If 
- `m`
-  is a generic method and the method invocation does
-  not
- provide explicit type arguments, then the applicability of
-  the
- method is inferred as specified in 
- [§18.5.1](jls-18.html#jls-18.5.1)
- .
- If 
- `m`
-  is a generic method and the method invocation
-  provides
- explicit type arguments, then let R1, ..., Rp (
- p
- ≥
-  1)
- be the type parameters of 
- `m`
- , let Bl be the declared bound
-  of
- Rl (1 ≤
- l
- ≤
- p
- ), and let U1, ..., Up
-  be
- the explicit type arguments given in the method invocation.
-  Then
- `m`
-  is 
- applicable by strict invocation
-  if
- both of the following are
-  true:
- For 1 ≤
- i
- ≤
- n
- , if 
- `ei`
-  is pertinent
-  to
- applicability then 
- `ei`
-  is compatible in a strict
-  invocation
- context with Fi 
- `[`
-  R1:=U1,
-  ...,
- Rp:=Up 
- `]`
-  ( 
- [§5.3](jls-5.html#jls-5.3)
- ).
- For 1 ≤
- l
- ≤
- p
- , Ul 
- `<:`
-  Bl 
- `[`
-  R1:=U1, ..., Rp:=Up 
- `]`
- .
- If 
- `m`
-  is not a generic method, then 
- `m`
-  is 
- applicable
- 
- by strict invocation
-  if, for 1 ≤
- i
- ≤
- n
- , either 
- `ei`
-  is compatible in a strict invocation
-  context
- with Fi ( 
- [§5.3](jls-5.html#jls-5.3)
- ) or 
- `ei`
-  is not
-  pertinent
- to
-  applicability.

If no method applicable by strict invocation is found, the search forapplicable methods continues with phase 2 ( [§15.12.2.3](jls-15.html#jls-15.12.2.3)).

Otherwise, the most specific method ( [§15.12.2.5](jls-15.html#jls-15.12.2.5))is chosen among the methods that are applicable by strictinvocation.

The meaning of an implicitly typed lambda expressionor an inexact method reference expression is sufficiently vague priorto resolving a target type that arguments containing these expressionsare not considered pertinent to applicability;they are simply ignored (except for their expected arity) untiloverload resolution is finished.

#### 15.12.2.3. Phase 2: Identify Matching Arity  Methods Applicable by Loose Invocation

Let `m` be a potentially applicable method( [§15.12.2.1](jls-15.html#jls-15.12.2.1)) with arity n and formalparameter types F1, ..., Fn, and let `e1`, ..., `en` be the actualargument expressions of the method invocation. Then:

- If 
- `m`
-  is a generic method and the method invocation does
-  not
- provide explicit type arguments, then the applicability of
-  the
- method is inferred as specified in 
- [§18.5.1](jls-18.html#jls-18.5.1)
- .
- If 
- `m`
-  is a generic method and the method invocation
-  provides
- explicit type arguments, then let R1, ..., Rp (
- p
- ≥
-  1)
- be the type parameters of 
- `m`
- , let Bl be the declared bound
-  of
- Rl (1 ≤
- l
- ≤
- p
- ), and let U1, ..., Up be
-  the
- explicit type arguments given in the method invocation. Then 
- `m`
- 
- is 
- applicable by loose invocation
-  if
-  both
- of the following are
-  true:
- For 1 ≤
- i
- ≤
- n
- , if 
- `ei`
-  is pertinent
-  to
- applicability ( 
- [§15.12.2.2](jls-15.html#jls-15.12.2.2)
- ) then 
- `ei`
-  is
- compatible in a loose invocation context
-  with
- Fi 
- `[`
-  R1:=U1, ..., Rp:=Up 
- `]`
- 
- ( 
- [§5.3](jls-5.html#jls-5.3)
- ).
- For 1 ≤
- l
- ≤
- p
- , Ul 
- `<:`
-  Bl 
- `[`
-  R1:=U1, ..., Rp:=Up 
- `]`
- .
- If 
- `m`
-  is not a generic method, then 
- `m`
-  is 
- applicable
- 
- by loose invocation
-  if, for 1 ≤
- i
- ≤
- n
- , either 
- `ei`
-  is compatible in a loose invocation
-  context
- with Fi ( 
- [§5.3](jls-5.html#jls-5.3)
- ) or 
- `ei`
-  is not
-  pertinent
- to
-  applicability.

If no method applicable by loose invocation is found, the search forapplicable methods continues with phase 3 ( [§15.12.2.4](jls-15.html#jls-15.12.2.4)).

Otherwise, the most specific method ( [§15.12.2.5](jls-15.html#jls-15.12.2.5))is chosen among the methods that are applicable by looseinvocation.

#### 15.12.2.4. Phase 3: Identify Methods  Applicable by Variable Arity Invocation

Where a variable arity method has formal parameter types F1, ...,Fn-1, Fn `[]`, let the i'th variable arityparameter type of the method be defined as follows:

- For 
- i
- ≤
- n
- -1, the 
- i
- 'th variable arity
-  parameter
- type is
-  Fi.
- For 
- i
- ≥
- n
- , the 
- i
- 'th variable arity
-  parameter
- type is
-  Fn.

Let `m` be a potentially applicable method ( [§15.12.2.1](jls-15.html#jls-15.12.2.1))with variable arity, let T1, ..., Tk be the first k variablearity parameter types of `m`, and let `e1`, ..., `ek` be the actualargument expressions of the method invocation. Then:

- If 
- `m`
-  is a generic method and the method invocation does
-  not
- provide explicit type arguments, then the applicability of
-  the
- method is inferred as specified in 
- [§18.5.1](jls-18.html#jls-18.5.1)
- .
- If 
- `m`
-  is a generic method and the method invocation
-  provides
- explicit type arguments, then let R1, ..., Rp (
- p
- ≥
-  1)
- be the type parameters of 
- `m`
- , let Bl be the declared bound
-  of
- Rl (1 ≤
- l
- ≤
- p
- ), and let U1, ..., Up be
-  the
- explicit type arguments given in the method invocation. Then 
- `m`
- 
- is 
- applicable by variable arity invocation
- 
- if:
- For 1 ≤
- i
- ≤
- k
- , if 
- `ei`
-  is pertinent
-  to
- applicability ( 
- [§15.12.2.2](jls-15.html#jls-15.12.2.2)
- ) then 
- `ei`
-  is
- compatible in a loose invocation context
-  with
- Ti 
- `[`
-  R1:=U1, ..., Rp:=Up 
- `]`
- 
- ( 
- [§5.3](jls-5.html#jls-5.3)
- ).
- For 1 ≤
- l
- ≤
- p
- , Ul 
- `<:`
-  Bl 
- `[`
-  R1:=U1, ..., Rp:=Up 
- `]`
- .
- If 
- `m`
-  is not a generic method, then 
- `m`
-  is 
- applicable
- 
- by variable arity invocation
-  if, for 1 ≤
- i
- ≤
- k
- , either 
- `ei`
-  is compatible in a loose
-  invocation
- context with Ti ( 
- [§5.3](jls-5.html#jls-5.3)
- ) or 
- `ei`
-  is
-  not
- pertinent to
-  applicability.

If no method applicable by variable arity invocation is found, then acompile-time error occurs.

Otherwise, the most specific method ( [§15.12.2.5](jls-15.html#jls-15.12.2.5))is chosen among the methods applicable by variable arityinvocation.

#### 15.12.2.5. Choosing the Most Specific Method

If more than one member method is both accessible and applicable to amethod invocation, it is necessary to choose one to provide thedescriptor for the run-time method dispatch. The Java programming language uses therule that the most specific method is chosen.

The informal intuition is that one method is more specific thananother if any invocation handled by the first method could be passedon to the other one without a compile-time error. In cases such as anexplicitly typed lambda expression argument( [§15.27.1](jls-15.html#jls-15.27.1)) or a variable arity invocation( [§15.12.2.4](jls-15.html#jls-15.12.2.4)), some flexibility is allowed toadapt one signature to the other.

One applicable method `m1` is more specific thananother applicable method `m2`, for an invocation with argumentexpressions `e1`, ..., `ek`, if any of the following are true:

- `m2`
-  is generic, and 
- `m1`
-  is inferred to be more specific
-  than
- `m2`
-  for argument expressions 
- `e1`
- , ..., 
- `ek`
-  by
- [§18.5.4](jls-18.html#jls-18.5.4)
- .
- `m2`
-  is not generic, and 
- `m1`
-  and 
- `m2`
-  are applicable by
-  strict
- or loose invocation, and where 
- `m1`
-  has formal parameter
-  types
- S1, ..., Sn and 
- `m2`
-  has formal parameter types T1,
-  ...,
- Tn, the type Si is 
- more specific
-  than
- Ti for argument 
- `ei`
-  for all 
- i
-  (1 ≤
- i
- ≤
- n
- , 
- n
-  = 
- k
- ).
- `m2`
-  is not generic, and 
- `m1`
-  and 
- `m2`
-  are applicable
-  by
- variable arity invocation, and where the first 
- k
-  variable
- arity parameter types of 
- `m1`
-  are S1, ..., Sk and the
-  first
- k
-  variable arity parameter types of 
- `m2`
-  are T1,
-  ...,
- Tk, the type Si is 
- more specific
-  than
- Ti for argument 
- `ei`
-  for all 
- i
-  (1 ≤
- i
- ≤
- k
- ). Additionally, if 
- `m2`
-  has 
- k
- +1 parameters, then
-  the
- k
- _
- +1_
- 'th variable arity parameter
-  type
- of 
- `m1`
-  is a subtype of the 
- k
- _
- +1_
- 'th
- variable arity parameter type of 
- `m2`
- .

The above conditions are the only circumstances under which one methodmay be more specific than another.

A type S is more specific than a type Tfor any expression if S `<:` T( [§4.10](jls-4.html#jls-4.10)).

A functional interface type S is more specificthan a functional interface type T for an expression `e` if all ofthe following are true:

The interface of S is neither a superinterface nor asubinterface of the interface of T.

If S or T is an intersection type, it is not the case thatany interface of S is a superinterface or a subinterface ofany interface of T. (The "interfaces of" an intersection typerefers here to the set of interfaces that appear as (possiblyparameterized) interface types in the intersection.)

- Let MTS be the function type of the capture of S, and
-  let
- MTT be the function type of T. MTS and MTT must have
-  the
- same type parameters (if any) ( 
- [§8.4.4](jls-8.html#jls-8.4.4)
- ).
- Let P1, ..., Pn be the formal parameter types of
-  MTS,
- adapted to the type parameters of
-  MTT.

Let P1', ..., Pn' be the formal parameter types of thefunction type of S (without capture), adapted to the typeparameters of MTT.

Let Q1, ..., Qn be the formal parameter types of MTT.

Then, for all i (1 ≤i≤n), Qi `<:` Pi and Qi = Pi'.

Generally, this rule asserts that the formalparameter types derived from S and T are the same. But inthe case in which S is a wildcard-parameterized type, thecheck is more complex in order to allow capture variables tooccur in formal parameter types: first, each formal parametertype of T must be a subtype of the corresponding formalparameter type of the capture of S; second, after mapping thewildcards to their bounds ( [§9.9](jls-9.html#jls-9.9)), theformal parameter types of the resulting function types are thesame.

- Let RS be the return type of MTS, adapted to the
-  type
- parameters of MTT, and let RT be the return type of
-  MTT.
- One of the following must be
-  true:
- `e`
-  is an explicitly typed lambda
-  expression
- ( 
- [§15.27.1](jls-15.html#jls-15.27.1)
- ), and one of the following
-  is
- true:
- RT is 
- `void`
- .
- RS 
- `<:`
-  RT.
- RS and RT are functional interface types, and there
-  is
- at least one result expression, and RS is more
-  specific
- than RT for each result expression of 
- `e`
- .

The result expression of a lambda expression with a blockbody is defined in [§15.27.2](jls-15.html#jls-15.27.2); the resultexpression of a lambda expression with an expression body issimply the body itself.

- RS is a primitive type, and RT is a reference type,
-  and
- there is at least one result expression, and each
-  result
- expression of 
- `e`
-  is a standalone
-  expression
- ( 
- [§15.2](jls-15.html#jls-15.2)
- ) of a primitive
-  type.
- RS is a reference type, and RT is a primitive type,
-  and
- there is at least one result expression, and each
-  result
- expression of 
- `e`
-  is either a standalone expression of
-  a
- reference type or a poly
-  expression.
- `e`
-  is an exact method reference
-  expression
- ( 
- [§15.13.1](jls-15.html#jls-15.13.1)
- ), and one of the following is
-  true:
- RT is 
- `void`
- .
- RS 
- `<:`
-  RT.
- RS is a primitive type, RT is a reference type, and
-  the
- compile-time declaration for the method reference has
-  a
- return type which is a primitive
-  type.
- RS is a reference type, RT is a primitive type, and
-  the
- compile-time declaration for the method reference has
-  a
- return type which is a reference
-  type.
- `e`
-  is a parenthesized expression, and one of
-  these
- conditions applies recursively to the contained
-  expression.
- `e`
-  is a conditional expression, and, for each of the
-  second
- and third operands, one of these conditions applies
-  recursively.
- `e`
-  is a 
- `switch`
-  expression, and, for each of its
-  result
- expressions, one of these conditions applies
-  recursively.

A method `m1` is strictly more specific thananother method `m2` if and only if `m1` is more specific than `m2` and`m2` is not more specific than `m1`.

A method is said to be maximally specific for amethod invocation if it is accessible and applicable and there is noother method that is accessible and applicable that is strictly morespecific.

If there is exactly one maximally specific method, then that method isin fact the most specific method; it isnecessarily more specific than any other accessible method that isapplicable. It is then subjected to some further compile-time checksas specified in [§15.12.3](jls-15.html#jls-15.12.3).

It is possible that no method is the most specific, because there aretwo or more methods that are maximally specific. In this case:

- If all the maximally specific methods have
-  override-equivalent
- signatures ( 
- [§8.4.2](jls-8.html#jls-8.4.2)
- ), and 
- exactly
- 
- one
-  of the maximally specific methods is
-  concrete
- (that is, neither 
- `abstract`
-  nor default), then it is the
-  most
- specific
-  method.
- Otherwise, if all the maximally specific methods
-  have
- override-equivalent signatures, and 
- all
-  the
- maximally specific methods are 
- `abstract`
-  or default, and
-  the
- declarations of these methods have the same erased
-  parameter
- types, and at least one maximally specific
-  method
- is 
- preferred
-  according to the rules
-  below,
- then the most specific method is chosen arbitrarily among
-  the
- subset of the maximally specific methods that are preferred. The most specific
-  method
- is then considered to be 
- `abstract`
- .

A maximally specific method is preferred if it has:

- a signature that is a subsignature of every
-  maximally
- specific method's signature;
-  and
- a return type R (possibly 
- `void`
- ), where either R is
-  the
- same as every maximally specific method's return type,
-  or
- R is a reference type and is a subtype of every
-  maximally
- specific method's return type (after adapting for any
-  type
- parameters ( 
- [§8.4.4](jls-8.html#jls-8.4.4)
- ) if the two
-  methods
- have the same
-  signature).

If no preferred method exists according to the above rules, thena maximally specific method is preferred if it:

- has a signature that is a subsignature of every
-  maximally
- specific method's signature;
-  and
- is return-type-substitutable ( 
- [§8.4.5](jls-8.html#jls-8.4.5)
- )
- for every maximally specific
-  method.

The thrown exception types of the most specific method arederived from the `throws` clauses of the maximally specificmethods, as follows:

- If the most specific method is generic, the 
- `throws`
-  clauses
- are first adapted to the type parameters of the
-  most
- specific method ( 
- [§8.4.4](jls-8.html#jls-8.4.4)
- ).
- If the most specific method is not generic but at least
-  one
- maximally specific method is generic, the 
- `throws`
-  clauses
- are first
-  erased.
- Then, the thrown exception types include every type
-  E
- which satisfies the following
-  constraints:

- E is mentioned in one of the 
- `throws`
-  clauses.
- For each 
- `throws`
-  clause, E is a subtype of some
-  type
- named in that
-  clause.

These rules for deriving a single method type from a group ofoverloaded methods are also used to identify the function typeof a functional interface ( [§9.9](jls-9.html#jls-9.9)).

- Otherwise, the method invocation is _ambiguous_,
and a compile-time error occurs.

#### 15.12.2.6. Method Invocation Type

The invocation type of a most specific accessibleand applicable method is a method type ( [§8.2](jls-8.html#jls-8.2))which expresses the target types of the invocation arguments, theresult (return type or `void`) of the invocation, and the exceptiontypes of the invocation. It is determined as follows:

- If the chosen method is generic and the method invocation does
not provide explicit type arguments, the invocation type is
inferred as specified in [§18.5.2](jls-18.html#jls-18.5.2 "18.5.2. Invocation Type Inference").

In this case, if the method invocation expression is a polyexpression, then its compatibility with a target type is asdetermined by [§18.5.2.1](jls-18.html#jls-18.5.2.1).

Testing for compatibility with a target type may occur multipletimes before making a final determination of the methodinvocation expression's target type and invocation type. Forexample, an enclosing method invocation expression may requiretesting the deeper method invocation expression forcompatibility with different methods' formal parameter types.

- If the chosen method is generic and the method
-  invocation
- provides explicit type arguments, let Pi be the
-  type
- parameters of the method and let Ti be the explicit
-  type
- arguments provided for the method invocation (1 ≤
- i
- ≤
- p
- ).
-  Then:
- If unchecked conversion was necessary for the method to
-  be
- applicable, then the invocation type's parameter types
-  are
- obtained by applying the substitution 
- `[`
-  P1:=T1,
- ..., Pp:=Tp 
- `]`
-  to the parameter types of
-  the
- method's type, and the invocation type's return type
-  and
- thrown types are given by the erasure of the return type
-  and
- thrown types of the method's
-  type.
- If unchecked conversion was not necessary for the method
-  to
- be applicable, then the invocation type is obtained
-  by
- applying the substitution 
- `[`
-  P1:=T1,
-  ...,
- Pp:=Tp 
- `]`
-  to the method's
-  type.
- If the chosen method is not generic,
-  then:
- If unchecked conversion was necessary for the method to
-  be
- applicable, the parameter types of the invocation type
-  are
- the parameter types of the method's type, and the
-  return
- type and thrown types are given by the erasures of
-  the
- return type and thrown types of the method's
-  type.
- Otherwise, if the chosen method
-  is
- the 
- `getClass`
-  method of the class 
- `Object`
- 
- ( 
- [§4.3.2](jls-4.html#jls-4.3.2)
- ), the invocation type is
-  the
- same as the method's type, except that the return type
-  is
- `Class`
-  
- `<`
-  
- `?`
-  
- `extends`
-  \|T\| 
- `>`
- , where T
-  is
- the type that was searched, as determined
-  by
- [§15.12.1](jls-15.html#jls-15.12.1)
- , and \|T\| denotes the
-  erasure
- of T ( 
- [§4.6](jls-4.html#jls-4.6)
- ).
- Otherwise, the invocation type is the same as the
-  method's
- type.

### 15.12.3. Compile-Time Step 3: Is the Chosen Method Appropriate?

If there is a most specific method declaration for a methodinvocation, it is called the compile-timedeclaration for the method invocation.

It is a compile-time error if an argument to a method invocation isnot compatible with its target type, as derived from the invocationtype of the compile-time declaration.

If the compile-time declaration is applicable by variable arityinvocation, then where the last formal parameter type of theinvocation type of the method is Fn `[]`, it is a compile-timeerror if the type which is the erasure of Fn is not accessible( [§6.6](jls-6.html#jls-6.6)) at the point of invocation.

If the compile-time declaration is `void`, then the method invocationmust be a top level expression (that is, the Expression in anexpression statement or in the ForInitor ForUpdate part of a `for` statement), or acompile-time error occurs. Such a method invocation produces no valueand so must be used only in a situation where a value is not needed.

In addition, whether the compile-time declaration is appropriate maydepend on the form of the method invocation expression before the leftparenthesis, as follows:

- If the form is 
- MethodName
-  \- that is, just an 
- Identifier
-  -
- and the compile-time declaration is an instance
-  method,
- then:
- It is a compile-time error if the method invocation
-  occurs
- in a static context ( 
- [§8.1.3](jls-8.html#jls-8.1.3)
- ).

Otherwise, let T be the class or interface to search( [§15.12.1](jls-15.html#jls-15.12.1)). It is a compile-time errorif the innermost enclosing class or interface declarationof the method invocation is neither T nor an inner class of T.

- If the form is 
- TypeName
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- , then the compile-time declaration must
-  be
- `static`
- , or a compile-time error
-  occurs.
- If the form is 
- ExpressionName
-  
- `.`
- \[TypeArguments\]_Identifier or Primary .
- \[TypeArguments\]_
- Identifier
- , then the compile-time declaration must not be
-  a
- `static`
-  method declared in an interface, or a
-  compile-time
- error
-  occurs.
- If the form is 
- `super`
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- ,
- then:
- It is a compile-time error if the compile-time
-  declaration
- is 
- `abstract`
- .
- It is a compile-time error if the method invocation
-  occurs
- in a static
-  context.
- If the form is 
- TypeName
-  
- `.`
-  
- `super`
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- ,
-  then:
- It is a compile-time error if the compile-time
-  declaration
- is 
- `abstract`
- .
- It is a compile-time error if the method invocation
-  occurs
- in a static
-  context.
- If 
- TypeName
-  denotes a class C, then if the class or
-  interface
- declaration immediately enclosing the method invocation is
-  not
- C or an inner class of C, a compile-time error
-  occurs.
- If 
- TypeName
-  denotes an interface, let E be the class
-  or
- interface declaration immediately enclosing the method
-  invocation.
- A compile-time error occurs if there exists a method,
-  distinct
- from the compile-time declaration, that
-  overrides
- ( 
- [§9.4.1](jls-9.html#jls-9.4.1)
- ) the compile-time
-  declaration
- from a direct superclass or direct superinterface of
-  E.

In the case that a superinterface overrides a methoddeclared in a grandparent interface, this rule prevents thechild interface from "skipping" the override by simplyadding the grandparent to its list of directsuperinterfaces. The appropriate way to access functionalityof a grandparent is through the direct superinterface, andonly if that interface chooses to expose the desiredbehavior. (Alternately, the programmer is free to define anadditional superinterface that exposes the desired behaviorwith a `super` method invocation.)

The compile-time parameter types andcompile-time result are determined as follows:

- If the compile-time declaration for the method
-  invocation
- is 
- not
-  a signature polymorphic method,
-  then:
- The compile-time parameter types are the types of the
-  formal
- parameters of the compile-time
-  declaration.

The compile-time result is the resultof the invocation type ofthe compile-time declaration ( [§15.12.2.6](jls-15.html#jls-15.12.2.6)).

- If the compile-time declaration for the method invocation is
-  a
- signature polymorphic method,
-  then:
- The compile-time parameter types are the types of the
-  actual
- argument expressions. An argument expression which is
-  the
- null literal 
- `null`
-  ( 
- [§3.10.8](jls-3.html#jls-3.10.8)
- )
-  is
- treated as having the type 
- `Void`
- .
- The compile-time result is determined as
-  follows:
- If the signature polymorphic method is either 
- `void`
-  or
- has a return type other than 
- `Object`
- , the
-  compile-time
- result is the result of the invocation type of the
-  compile-time
- declaration ( 
- [§15.12.2.6](jls-15.html#jls-15.12.2.6)
- ).
- Otherwise, if the method invocation expression is
-  an
- expression statement, the compile-time result is 
- `void`
- .
- Otherwise, if the method invocation expression is
-  the
- operand of a cast expression ( 
- [§15.16](jls-15.html#jls-15.16)
- ),
- the compile-time result is the erasure of the type of
-  the
- cast expression ( 
- [§4.6](jls-4.html#jls-4.6)
- ).
- Otherwise, the compile-time result is the
-  signature
- polymorphic method's return type, 
- `Object`
- .

A method is signature polymorphic if all of thefollowing are true:

- It is declared in the 
- `java.lang.invoke.MethodHandle`
-  class or the 
- `java.lang.invoke.VarHandle`
-  class.
- It has a single variable arity parameter ( 
- [§8.4.1](jls-8.html#jls-8.4.1)
- )
- whose declared type is 
- `Object`
-  
- `[]`
- .
- It is 
- `native`
- .

The following compile-time information is then associated with themethod invocation for use at run time:

- The name of the
-  method.
- The qualifying class or interface of the method
-  invocation
- ( 
- [§13.1](jls-13.html#jls-13.1)
- ).
- The number of parameters and the compile-time parameter
-  types,
- in
-  order.
- The compile-time
-  result.
- The invocation mode, computed as
-  follows:
- If the compile-time declaration has the 
- `static`
-  modifier,
- then the invocation mode is 
- `static`
- .
- Otherwise, if the part of the method invocation before
-  the
- left parenthesis is of the form 
- `super`
-  
- `.`
-  
- Identifier
- 
- or of the form 
- TypeName
-  
- `.`
-  
- `super`
-  
- `.`
-  
- Identifier
- ,
- then the invocation mode is 
- `super`
- .

Otherwise, if the qualifying class or interface of the methodinvocation is in fact an interface, then the invocation mode is`interface`.

- Otherwise, the invocation mode is `virtual`.

If the result of the invocation type of the compile-time declarationis not `void`, then the type of the method invocation expression isobtained by applying capture conversion ( [§5.1.10](jls-5.html#jls-5.1.10))to the return type of the invocation type of the compile-timedeclaration.

### 15.12.4. Run-Time Evaluation of Method Invocation

At run time, methodinvocation requires five steps. First, a targetreference may be computed. Second, the argument expressionsare evaluated. Third, the accessibility of the method to be invoked ischecked. Fourth, the actual code for the method to be executed islocated. Fifth, a new activation frame is created, synchronization isperformed if necessary, and control is transferred to the methodcode.

#### 15.12.4.1. Compute Target Reference (If Necessary)

Thereare six cases to consider, depending on the form of the methodinvocation:

- If the form is 
- MethodName
-  \- that is, just an 
- Identifier
-  -
- then:
- If the invocation mode is 
- `static`
- , then there is no
-  target
- reference.
- Otherwise, let T be the enclosing type declaration
-  of
- which the method is a member, and let 
- n
-  be an
-  integer
- such that T is the 
- n
- 'th lexically enclosing
-  type
- declaration of the class whose declaration
-  immediately
- contains the method invocation. The target reference is
-  the
- n
- 'th lexically enclosing instance of 
- `this`
- .

It is a compile-time error if the n'th lexicallyenclosing instance of `this` does not exist.

- If the form is 
- TypeName
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- , then there is no target
-  reference.
- If form is 
- ExpressionName
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- ,
-  then:
- If the invocation mode is 
- `static`
- , then there is no
-  target
- reference. The 
- ExpressionName
-  is evaluated, but the
-  result
- is then
-  discarded.
- Otherwise, the target reference is the value denoted
-  by
- ExpressionName
- .
- If the form is 
- Primary
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- 
- involved,
-  then:
- If the invocation mode is 
- `static`
- , then there is no
-  target
- reference. The 
- Primary
-  expression is evaluated, but
-  the
- result is then
-  discarded.
- Otherwise, the 
- Primary
-  expression is evaluated and
-  the
- result is used as the target
-  reference.

In either case, if the evaluation of the Primary expressioncompletes abruptly, then no part of any argument expressionappears to have been evaluated, and the method invocationcompletes abruptly for the same reason.

- If the form is 
- `super`
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- ,
- then the target reference is the value of 
- `this`
- .
- If the form is 
- TypeName
-  
- `.`
-  
- `super`
-  
- `.`
- _
- \[TypeArguments\]_
- Identifier
- , then if 
- TypeName
-  denotes
-  a
- class, the target reference is the value
-  of
- TypeName
-  
- `.`
-  
- `this`
- ; otherwise, the target reference is
-  the
- value of 
- `this`
- .

Example 15.12.4.1-1. Target References and static Methods

When a target reference is computed and thendiscarded because the invocation mode is `static`, the reference isnot examined to see whether it is `null`:

```
class Test1 {
    static void mountain() {
        System.out.println("Monadnock");
    }
    static Test1 favorite(){
        System.out.print("Mount ");
        return null;
    }
    public static void main(String[] args) {
        favorite().mountain();
    }
}

```

which prints:

```
Mount Monadnock

```

Here `favorite()` returns `null`,yet no `NullPointerException` is thrown.

Example 15.12.4.1-2. Evaluation Order During Method Invocation

As part of an instance method invocation( [§15.12](jls-15.html#jls-15.12)), there is an expression that denotes theobject to be invoked. This expression appears to be fully evaluatedbefore any part of any argument expression to the method invocation isevaluated.

So, for example, in:

```
class Test2 {
    public static void main(String[] args) {
        String s = "one";
        if (s.startsWith(s = "two"))
            System.out.println("oops");
    }
}

```

the occurrence of `s` before" `.startsWith`" is evaluated first, before theargument expression `s = "two"`. Therefore, areference to the string `"one"` is remembered as thetarget reference before the local variable `s` ischanged to refer to the string `"two"`. As a result,the `startsWith` method is invoked for targetobject `"one"` withargument `"two"`, so the result of the invocation is`false`, as the string `"one"` does not startwith `"two"`. It follows that the test program doesnot print " `oops`".

#### 15.12.4.2. Evaluate Arguments

Theprocess of evaluating the argument list differs, depending on whetherthe method being invoked is a fixed arity method or a variable aritymethod ( [§8.4.1](jls-8.html#jls-8.4.1)).

If the method being invoked is a variable arity method `m`, it necessarily hasn \> 0 formal parameters, and the n'th parameter type of theinvocation type ( [§15.12.2.6](jls-15.html#jls-15.12.2.6)) of `m` necessarily has typeT `[]` for some T. Let k be the number of actual argumentexpressions in the method invocation: if k≠n, or if k =n and the type of the k'th argument expression is not assignmentcompatible with T `[]`, then `m` was found applicable by variable arityinvocation ( [§15.12.2.4](jls-15.html#jls-15.12.2.4)). In this case, the argument list( `e1`, ..., `en-1`, `en`, ..., `ek`) is evaluated as if it were written as( `e1`, ..., `en-1`, `new` \|T `[]` \| `{` `en`, ..., `ek` `}`),where \|T `[]` \| denotes the erasure ( [§4.6](jls-4.html#jls-4.6)) ofT `[]`.

The preceding paragraph is crafted to handle the interaction ofparameterized types and array types that occurs in a Java Virtual Machine with erasedgenerics. Namely, if the element type T of the variable arrayparameter is non-reifiable, e.g. `List<String>`,then special care must be taken with the array creation expression( [§15.10](jls-15.html#jls-15.10)) because the created array's element typemust be reifiable. By erasing the array type of the final expressionin the argument list, we are guaranteed to obtain a reifiable elementtype. Then, since the array creation expression appears in aninvocation context ( [§5.3](jls-5.html#jls-5.3)), an uncheckedconversion is possible from the array type with reifiable element typeto an array type with non-reifiable element type, specifically that ofthe variable arity parameter. A Java compiler is required to give acompile-time unchecked warning at this conversion. Oracle's referenceimplementation of a Java compiler identifies this unchecked warningas a more informative unchecked generic array creation.

The argument expressions (possibly rewritten as described above) arenow evaluated to yield argument values. Eachargument value corresponds to exactly one of the method's nformal parameters.

The argument expressions, if any, are evaluated in order, from left toright. If the evaluation of any argument expression completesabruptly, then no part of any argument expression to its right appearsto have been evaluated, and the method invocation completes abruptlyfor the same reason. The result of evaluating the j'th argumentexpression is the j'th argument value, for 1 ≤j≤n. Evaluation then continues, using the argument values, asdescribed below.

#### 15.12.4.3. Check Accessibility of Type and Method

In this section:

- Let D be the class containing the method
-  invocation.
- Let Q be the qualifying class or interface of the method
-  invocation
- ( 
- [§13.1](jls-13.html#jls-13.1)
- ).
- Let 
- `m`
-  be the name of the method as determined at compile
-  time
- ( 
- [§15.12.3](jls-15.html#jls-15.12.3)
- ).

An implementation of the Java programming language must ensure, as part of linkage,that the class or interface Q is accessible:

- If Q is in the same package as D, then Q is
-  accessible.
- If Q is in a different package than
-  D,
- and their packages are in the same
-  module,
- and Q is 
- `public`
-  or 
- `protected`
- ,
- then Q is
-  accessible.
- If Q is in a different package than
-  D,
- and their packages are in different
-  modules,
- and Q's module exports Q's package to D's
-  module,
- and Q is 
- `public`
-  or 
- `protected`
- , then Q is
-  accessible.

If Q is `protected`, it is necessarily a nestedclass or interface, so at compile time, its accessibility is affectedby the accessibility of classes and interfaces enclosing itsdeclaration. However, during linkage, its accessibility is notaffected by the accessibility of classes and interfaces enclosing itsdeclaration. Moreover, during linkage, a `protected` Q is asaccessible as a `public` Q. These discrepancies between accesscontrol at compile time ( [§6.6](jls-6.html#jls-6.6)) and access controlat run time are due to limitations in the Java Virtual Machine.

The implementation must also ensure, during linkage, that the method`m` can still be found in Q or a superclass or superinterface of Q.If `m` cannot be found, then a `NoSuchMethodError` (which is a subclass of `IncompatibleClassChangeError`)occurs. If `m` can be found, then let C be the class or interface thatdeclares `m`. The implementation must ensure, during linkage, that thedeclaration of `m` in C is accessible to D:

- If 
- `m`
-  is 
- `public`
- , then 
- `m`
-  is
-  accessible.
- If 
- `m`
-  is 
- `protected`
- , then 
- `m`
-  is accessible iff (i) either
-  D
- is in the same package as C, or D is a subclass of C or
-  C
- itself; and (ii) if 
- `m`
-  is a 
- `protected`
-  instance method,
-  then
- Q must be a subclass of D or D
-  itself.

This is the only place where Q is involved inchecks for `m`, because a `protected` instance method may onlybe invoked via a qualifying class or interface that aligns withthe invoker's type.

- If 
- `m`
-  has package access, then 
- `m`
-  is accessible iff D
-  is
- in the same package as
-  C.
- If 
- `m`
-  is 
- `private`
- , then 
- `m`
-  is accessible iff D is
-  C,
- or D encloses C, or C encloses D, or C and D
-  are
- both enclosed by a third class or
-  interface.

If either Q or `m` is not accessible, then an `IllegalAccessError` occurs( [§12.3](jls-12.html#jls-12.3)).

If the invocation mode is `interface`, then the implementation mustcheck that the target reference class still implements the specifiedinterface. If the target reference class does not still implement theinterface, then an `IncompatibleClassChangeError` occurs.

#### 15.12.4.4. Locate Method to Invoke

As in the previous section ( [§15.12.4.3](jls-15.html#jls-15.12.4.3)):

- Let Q be the qualifying class or interface of the method
-  invocation
- ( 
- [§13.1](jls-13.html#jls-13.1)
- ).
- Let 
- `m`
-  be the method found in Q or a superclass
-  or
- superinterface of Q. (Note that 
- `m`
-  was merely the name of
-  the
- method in the previous section; here it is the actual
-  declaration.)
- Let C be the class or interface that declares 
- `m`
- .

The strategy for locating a method to invoke depends on the invocationmode:

- If the invocation mode is 
- `static`
- , no target reference
-  is
- needed and overriding is not allowed. Method 
- `m`
-  of class
-  or
- interface C is the one to be
-  invoked.
- Otherwise, an instance method is to be invoked and there is
-  a
- target reference. If the target reference is 
- `null`
- , a 
- `NullPointerException`
-  is
- thrown at this point. Otherwise, the target reference is said
-  to
- refer to a 
- target object
-  and will be
-  used
- as the value of the keyword 
- `this`
-  in the invoked method.
-  The
- other three possibilities for the invocation mode are
-  then
- considered:
- If the invocation mode is 
- `super`
- , overriding is
-  not
- allowed. Method 
- `m`
-  of class or interface C is the one
-  to
- be invoked. If 
- `m`
-  is 
- `abstract`
- , an 
- `AbstractMethodError`
-  is
-  thrown.

Otherwise, if the invocation mode is `virtual`, and Q and`m` jointly indicate a signature polymorphic method( [§15.12.3](jls-15.html#jls-15.12.3)), then the target object isan instance of `java.lang.invoke.MethodHandle` or `java.lang.invoke.VarHandle`. The targetobject encapsulates state which is matched against theinformation associated with the method invocation at compiletime. Details of this matching are given in The Java Virtual Machine Specification, Java SE 20 Edition and theJava SE Platform API. If matching succeeds, then either the methodreferenced by the `java.lang.invoke.MethodHandle` instance is directly andimmediately invoked, or the variable represented by the`java.lang.invoke.VarHandle` instance is directly and immediately accessed,and in either case the procedure in§15.12.4.5 is not executed.If matching fails, then a `java.lang.invoke.WrongMethodTypeException` is thrown.

- Otherwise, the invocation mode is `interface` or `virtual`.

If the method `m` of class or interface C is `private`,then it is the method to be invoked.

Otherwise, overriding may occur. A dynamic methodlookup, specified below, is used to locate themethod to invoke. The lookup procedure starts from classR, the actual run-time class of the target object.

Note that for invocation mode `interface`, Rnecessarily implements Q; for invocation mode `virtual`, Ris necessarily either Q or a subclass of Q. If the targetobject is an array, then R is a "class" representing anarray type.

The procedure for dynamic method lookup is as follows. Let S be theclass to search, beginning with R. Then:

- If class S contains a declaration for a method that
-  overrides
- method 
- `m`
-  of class or interface C from
-  R
- ( 
- [§8.4.8.1](jls-8.html#jls-8.4.8.1)
- ), then that overriding method
-  is
- the method to be invoked, and the procedure
-  terminates.
- Otherwise, if S has a superclass, then steps 1 and 2 of
-  this
- lookup procedure are performed recursively using the
-  direct
- superclass of S in place of S; the method to be invoked,
-  if
- any, is the result of the recursive invocation of this
-  lookup
- procedure.
- If no method is found by the previous two steps,
-  the
- superinterfaces of S are searched for a suitable
-  method.
- A set of candidate methods is considered with the
-  following
- properties:
- (i) each method is declared in a (direct or
-  indirect)
- superinterface of
-  R;
- (ii) each method has the name and descriptor required by
-  the
- method
-  invocation;
- (iii) each method is non- 
- `static`
-  and non- 
- `private`
- ;
- (iv) for each method, where the method's declaring interface
-  is
- I, there is no other method satisfying (i) through (iii)
-  that
- is declared in a subinterface of
-  I.
- If this set contains a default method, one such method is
-  the
- method to be invoked. Otherwise, an 
- `abstract`
-  method in the
-  set
- is selected as the method to be
-  invoked.

Dynamic method lookup may cause the following errors to occur:

- If the method to be invoked is 
- `abstract`
- , an 
- `AbstractMethodError`
-  is
-  thrown.
- If the method to be invoked is 
- `default`
- , and more than
-  one
- default method appears in the set of candidates in step 3
-  above,
- an 
- `IncompatibleClassChangeError`
-  is
-  thrown.
- If the invocation mode is 
- `interface`
-  and the method to
-  be
- invoked is neither 
- `public`
-  nor 
- `private`
- , an 
- `IllegalAccessError`
-  is
-  thrown.

The above procedure (if it terminates withouterror) will find a non- `abstract`,accessible method to invoke, provided that all classes and interfacesin the program have been consistently compiled. However, if this isnot the case, then various errors may occur, as specified above;additional details about the behavior of the Java Virtual Machine under thesecircumstances are given by The Java Virtual Machine Specification, Java SE 20 Edition.

The dynamic lookup process, while described hereexplicitly, will often be implemented implicitly, for example as aside-effect of the construction and use of per-class method dispatchtables, or the construction of other per-class structures used forefficient dispatch.

Example 15.12.4.4-1. Overriding and Method Invocation

```
class Point {
    final int EDGE = 20;
    int x, y;
    void move(int dx, int dy) {
        x += dx; y += dy;
        if (Math.abs(x) >= EDGE || Math.abs(y) >= EDGE)
            clear();
    }
    void clear() {
        System.out.println("\tPoint clear");
        x = 0; y = 0;
    }
}
class ColoredPoint extends Point {
    int color;
    void clear() {
        System.out.println("\tColoredPoint clear");
        super.clear();
        color = 0;
    }
}

```

Here, the subclass `ColoredPoint`extends the `clear` abstraction defined by itssuperclass `Point`. It does so by overridingthe `clear` method with its own method, which invokesthe `clear` method of its superclass, using theform `super.clear()`.

This method is then invoked whenever the targetobject for an invocation of `clear` isa `ColoredPoint`. Even themethod `move` in `Point` invokesthe `clear` method ofclass `ColoredPoint` when the class of `this`is `ColoredPoint`, as shown by the output of thistest program:

```
class Test1 {
    public static void main(String[] args) {
        Point p = new Point();
        System.out.println("p.move(20,20):");
        p.move(20, 20);

        ColoredPoint cp = new ColoredPoint();
        System.out.println("cp.move(20,20):");
        cp.move(20, 20);

        p = new ColoredPoint();
        System.out.println("p.move(20,20), p colored:");
        p.move(20, 20);
    }
}

```

which is:

```
p.move(20,20):
        Point clear
cp.move(20,20):
        ColoredPoint clear
        Point clear
p.move(20,20), p colored:
        ColoredPoint clear
        Point clear

```

Overriding is sometimes called "late-boundself-reference"; in this example it means that the referenceto `clear` in the bodyof `Point.move` (which is really syntactic shorthandfor `this.clear`) invokes a method chosen "late" (atrun time, based on the run-time class of the object referenced by`this`) rather than a method chosen "early" (at compile time, basedonly on the type of `this`). This provides the programmer a powerfulway of extending abstractions and is a key idea in object-orientedprogramming.

Example 15.12.4.4-2. Method Invocation Using super

An overridden instance method of a superclass may beaccessed by using the keyword `super` to access the members of theimmediate superclass, bypassing any overriding declaration in theclass that contains the method invocation.

When accessing an instance variable, `super` meansthe same as a cast of `this` ( [§15.11.2](jls-15.html#jls-15.11.2)), but thisequivalence does not hold true for method invocation. This isdemonstrated by the example:

```
class T1 {
    String s() { return "1"; }
}
class T2 extends T1 {
    String s() { return "2"; }
}
class T3 extends T2 {
    String s() { return "3"; }
    void test() {
        System.out.println("s()=\t\t"          + s());
        System.out.println("super.s()=\t"      + super.s());
        System.out.println("((T2)this).s()=\t" + ((T2)this).s());
        System.out.println("((T1)this).s()=\t" + ((T1)this).s());
    }
}
class Test2 {
    public static void main(String[] args) {
        T3 t3 = new T3();
        t3.test();
    }
}

```

which produces the output:

```
s()=            3
super.s()=      2
((T2)this).s()= 3
((T1)this).s()= 3

```

The casts to types `T1`and `T2` do not change the method that is invoked,because the instance method to be invoked is chosen according to therun-time class of the object referred to by `this`. A cast does notchange the class of an object; it only checks that the class iscompatible with the specified type.

#### 15.12.4.5. Create Frame, Synchronize, Transfer Control

Amethod `m` in some class S has been identified as the one to beinvoked.

Now anew activation frame is created, containing thetarget reference (if any) and the argument values (if any), as well asenough space for the local variables and stack for the method to beinvoked and any other bookkeeping information that may be required bythe implementation (stack pointer, program counter, reference toprevious activation frame, and the like). If there is not sufficientmemory available to create such an activation frame, a `StackOverflowError` isthrown.

The newly created activation frame becomes the current activationframe. The effect of this is to assign the argument values tocorresponding freshly created parameter variables of the method, andto make the target reference available as `this`, if there is a targetreference. Before each argument value is assigned to its correspondingparameter variable, it is subjected to invocation conversion ( [§5.3](jls-5.html#jls-5.3)).

Ifthe erasure ( [§4.6](jls-4.html#jls-4.6)) of the type of the methodbeing invoked differs in its signature from the erasure of the type ofthe compile-time declaration for the method invocation( [§15.12.3](jls-15.html#jls-15.12.3)), then if any of the argument values isan object which is not an instance of a subclass or subinterface ofthe erasure of the corresponding formal parameter type in thecompile-time declaration for the method invocation, then a `ClassCastException` isthrown.

If the method `m` is a`native` method but the necessary native, implementation-dependentbinary code has not been loaded or otherwise cannot be dynamicallylinked, then an `UnsatisfiedLinkError` is thrown.

If the method `m` is not`synchronized`, control is transferred to the body of the method `m`to be invoked.

If the method `m` is`synchronized`, then an object must be locked before the transfer ofcontrol. No further progress can be made until the current thread canobtain the lock. If there is a target reference, then the targetobject must be locked; otherwise the `Class` object for class S, theclass of the method `m`, must be locked. Control is then transferredto the body of the method `m` to be invoked. The object isautomatically unlocked when execution of the body of the method hascompleted, whether normally or abruptly. The locking and unlockingbehavior is exactly as if the body of the method were embedded in a`synchronized` statement ( [§14.19](jls-14.html#jls-14.19)).

Example 15.12.4.5-1. Invoked Method Signature Has Different Erasure ThanCompile-Time Method Signature

Consider the declarations:

```
abstract class C<T> {
    abstract T id(T x);
}
class D extends C<String> {
    String id(String x) { return x; }
}

```

Now, given an invocation:

```
C c = new D();
c.id(new Object());  // fails with a ClassCastException

```

The erasure of the actual method beinginvoked, `D.id()`, differs in its signature from thatof the compile-time method declaration, `C.id()`. Theformer takes an argument of type `String` while the latter takes anargument of type `Object`. The invocation fails with a `ClassCastException` beforethe body of the method is executed.

Such situations can only arise if the program givesrise to a compile-time unchecked warning ( [§4.8](jls-4.html#jls-4.8),[§5.1.6](jls-5.html#jls-5.1.6), [§5.1.9](jls-5.html#jls-5.1.9),[§8.4.1](jls-8.html#jls-8.4.1), [§8.4.8.3](jls-8.html#jls-8.4.8.3),[§15.13.2](jls-15.html#jls-15.13.2), [§15.12.4.2](jls-15.html#jls-15.12.4.2),[§15.27.3](jls-15.html#jls-15.27.3)).

Implementations can enforce these semantics bycreating bridge methods. In the above example,the following bridge method would be created inclass `D`:

```
Object id(Object x) { return id((String) x); }

```

This is the method that would actually be invoked bythe Java Virtual Machine in response to the call `c.id(new
Object())` shown above, and it will execute the cast andfail, as required.

## 15.13. Method Reference Expressions

A method reference expression is used to refer to the invocation of amethod without actually performing the invocation. Certain forms ofmethod reference expression also allow class instance creation( [§15.9](jls-15.html#jls-15.9)) or array creation( [§15.10](jls-15.html#jls-15.10)) to be treated as if it were a methodinvocation.

MethodReference:

[ExpressionName](jls-6.html#jls-ExpressionName) `::`\[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier)

[Primary](jls-15.html#jls-Primary) `::`\[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier)

[ReferenceType](jls-4.html#jls-ReferenceType) `::`\[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier)

`super` `::`\[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier)

[TypeName](jls-6.html#jls-TypeName) `.` `super` `::`\[ [TypeArguments](jls-4.html#jls-TypeArguments)\] [Identifier](jls-3.html#jls-Identifier)

[ClassType](jls-4.html#jls-ClassType) `::`\[ [TypeArguments](jls-4.html#jls-TypeArguments)\] `new`

[ArrayType](jls-4.html#jls-ArrayType) `::` `new`

If TypeArguments is present to the right of `::`, then it isa compile-time error if any of the type arguments are wildcards( [§4.5.1](jls-4.html#jls-4.5.1)).

If a method reference expression has the form ExpressionName `::`\[TypeArguments\]_Identifier or Primary ::\[TypeArguments\]_Identifier, it is a compile-timeerror if the type of the ExpressionName or Primary is not areference type.

If a method reference expression has the form `super` `::`_\[TypeArguments\]_Identifier, let E be the class or interfacedeclaration immediately enclosing the method reference expression.It is a compile-time error if E is the class `Object` or if Eis an interface.

If a method reference expression has the form TypeName `.` `super` `::`_\[TypeArguments\]_Identifier, then:

- If 
- TypeName
-  denotes a class, C, then it is a
-  compile-time
- error if C is not a lexically enclosing class of the
-  current
- class, or if C is the class 
- `Object`
- .
- If 
- TypeName
-  denotes an interface, I, then let E be
-  the
- class or interface declaration immediately enclosing the
-  method
- reference expression. It is a compile-time error if I is
-  not
- a direct superinterface of E, or if there exists some
-  other
- direct superclass or direct superinterface of E, J,
-  such
- that J is a subclass or subinterface of
-  I.
- If 
- TypeName
-  denotes a type variable, then a compile-time
-  error
- occurs.

If a method reference expression has the form `super` `::`\[TypeArguments\]_Identifier or TypeName . super ::\[TypeArguments\]_Identifier, it is a compile-timeerror if the expression occurs in a static context( [§8.1.3](jls-8.html#jls-8.1.3)).

If a method reference expression has the form ClassType `::`\[TypeArguments\] `new`, then:

- ClassType
-  must name a class that is
-  accessible
- ( 
- [§6.6](jls-6.html#jls-6.6)
- ), non- 
- `abstract`
- , and not an
-  enum
- class, or a compile-time error
-  occurs.
- If 
- ClassType
-  denotes a parameterized
-  type
- ( 
- [§4.5](jls-4.html#jls-4.5)
- ), then it is a compile-time error
-  if
- any of its type arguments are
-  wildcards.
- If 
- ClassType
-  denotes a raw type ( 
- [§4.8](jls-4.html#jls-4.8)
- ),
- then it is a compile-time error if 
- TypeArguments
-  is
-  present
- after the 
- `::`
- .

If a method reference expression has the form ArrayType `::` `new`, then ArrayType must denote a type that is reifiable( [§4.7](jls-4.html#jls-4.7)), or a compile-time error occurs.

The target reference of an instance method( [§15.12.4.1](jls-15.html#jls-15.12.4.1)) may be provided by the methodreference expression using an ExpressionName, a Primary, or`super`, or it may be provided later when the method is invoked. Theimmediately enclosing instance of a new inner class instance( [§15.9.2](jls-15.html#jls-15.9.2)) is provided by alexically enclosing instance of `this`( [§8.1.3](jls-8.html#jls-8.1.3)).

When more than one member method of a type has the same name, or whena class has more than one constructor, the appropriate method orconstructor is selected based on the functional interface typetargeted by the method reference expression, as specified in[§15.13.1](jls-15.html#jls-15.13.1).

If a method or constructor is generic, the appropriate type argumentsmay either be inferred or provided explicitly. Similarly, the typearguments of a generic type mentioned by the method referenceexpression may be provided explicitly or inferred.

Method reference expressions are always poly expressions( [§15.2](jls-15.html#jls-15.2)).

It is a compile-time error if a method reference expression occurs ina program in someplace other than an assignment context( [§5.2](jls-5.html#jls-5.2)), an invocation context( [§5.3](jls-5.html#jls-5.3)), or a casting context( [§5.5](jls-5.html#jls-5.5)).

Evaluation of a method reference expression produces an instance of afunctional interface type ( [§9.8](jls-9.html#jls-9.8)). Thisdoes not cause the execution of the correspondingmethod; instead, the execution may occur at a later time when anappropriate method of the functional interface is invoked.

Here are some method reference expressions, firstwith no target reference and then with a target reference:

```
String::length             // instance method
System::currentTimeMillis  // static method
List<String>::size  // explicit type arguments for generic type
List::size          // inferred type arguments for generic type
int[]::clone
T::tvarMember

System.out::println
"abc"::length
foo[x]::bar
(test ? list.replaceAll(String::trim) : list) :: iterator
super::toString

```

Here are some more method reference expressions:

```
String::valueOf       // overload resolution needed
Arrays::sort          // type arguments inferred from context
Arrays::<String>sort  // explicit type arguments

```

Here are some method reference expressions thatrepresent a deferred creation of an object or an array:

```
ArrayList<String>::new     // constructor for parameterized type
ArrayList::new             // inferred type arguments
                           // for generic class
Foo::<Integer>new          // explicit type arguments
                           // for generic constructor
Bar<String>::<Integer>new  // generic class, generic constructor
Outer.Inner::new           // inner class constructor
int[]::new                 // array creation

```

It is not possible to specify a particular signatureto be matched, for example, `Arrays::sort(int[])`.Instead, the functional interface provides argument types that areused as input to the overload resolution algorithm( [§15.12.2](jls-15.html#jls-15.12.2)). This should satisfy the vast majorityof use cases; when the rare need arises for more precise control, alambda expression can be used.

The use of type argument syntax in the class namebefore a delimiter ( `List<String>::size`)raises the parsing problem of distinguishing between `<` as atype argument bracket and `<` as a less-than operator. In theory,this is no worse than allowing type arguments in cast expressions;however, the difference is that the cast case only comes up when a`(` token is encountered; with the addition of method referenceexpressions, the start of every expression ispotentially a parameterized type.

### 15.13.1. Compile-Time Declaration of a Method Reference

The compile-time declaration of a methodreference expression is the method to which the expression refers. Inspecial cases, the compile-time declaration does not actually exist,but is a notional method that represents a class instance creation oran array creation. The choice of compile-time declaration depends on afunction type targeted by the expression, just as the compile-timedeclaration of a method invocation depends on the invocation'sarguments ( [§15.12.3](jls-15.html#jls-15.12.3)).

The search for a compile-time declaration mirrors the process formethod invocations in [§15.12.1](jls-15.html#jls-15.12.1) and[§15.12.2](jls-15.html#jls-15.12.2), as follows:

- First, a type to search is
-  determined:
- If the method reference expression has the
-  form
- ExpressionName
-  
- `::`
- \[TypeArguments\]_Identifier or Primary ::
- \[TypeArguments\]_
- Identifier
- , the type to search is the type of
-  the
- expression preceding the 
- `::`
-  token.
- If the method reference expression has the
-  form
- ReferenceType
-  
- `::`
- _
- \[TypeArguments\]_
- Identifier
- , the type to search is the result of
-  capture
- conversion ( 
- [§5.1.10](jls-5.html#jls-5.1.10)
- ) applied
-  to
- ReferenceType
- .
- If the method reference expression has the form 
- `super`
-  
- `::`
- _
- \[TypeArguments\]_
- Identifier
- , the type
-  to
- search is the superclass type of the immediately enclosing
-  class
- or interface declaration of the method reference
-  expression.

Let T be the class or interface declaration immediatelyenclosing the method reference expression. It is a compile-timeerror if T is the class `Object` or an interface.

- If the method reference expression has the form _TypeName_ `.` `super` `::`_\[TypeArguments\]__Identifier_,
then if _TypeName_ denotes a class, the type to search is
the superclass type of the named class; otherwise,
_TypeName_ denotes an interface to search.

It is a compile-time error if TypeName is neither a lexicallyenclosing class or interface declaration of the method referenceexpression, nor a direct superinterface of the immediatelyenclosing class or interface declaration of the method referenceexpression.

It is a compile-time error if TypeName is the class Object.

It is a compile-time error if TypeName is an interface,and there exists some other direct superclass or directsuperinterface of the immediately enclosing class or interfacedeclaration of the method reference expression, J, such thatJ is a subclass or subinterface of TypeName.

- For the two other forms (involving 
- `::`
-  
- `new`
- ),
-  the
- referenced method is notional and there is no type
-  to
- search.
- Second, given a targeted function type with 
- n
-  parameters,
-  a
- set of potentially applicable methods is
-  identified:
- If the method reference expression has the
-  form
- ReferenceType
-  
- `::`
- _
- \[TypeArguments\]_
- Identifier
- , then the potentially applicable methods
-  are:
- the member methods of the type to search that would
-  be
- potentially applicable ( 
- [§15.12.2.1](jls-15.html#jls-15.12.2.1)
- )
- for a method invocation which names 
- Identifier
- ,
-  has
- arity 
- n
- , has type arguments 
- TypeArguments
- ,
-  and
- appears in the same class as the method
-  reference
- expression;
-  plus
- the member methods of the type to search that would
-  be
- potentially applicable for a method invocation which
-  names
- Identifier
- , has arity 
- n
- -1, has type
-  arguments
- TypeArguments
- , and appears in the same class
-  as
- the method reference
-  expression.

Two different arities, n and n-1,are considered, to account for the possibility that this formrefers to either a `static` method or an instance method.

- If the method reference expression has the form _ClassType_ `::`_\[TypeArguments\]_ `new`, then the potentially
applicable methods are a set of notional methods
corresponding to the constructors of _ClassType_.

If ClassType is a raw type, but is not a non- `static`member type of a raw type, the candidate notional membermethods are those specified in [§15.9.3](jls-15.html#jls-15.9.3)for a class instance creation expression that uses `<>`to elide the type arguments to a class. Otherwise, thecandidate notional member methods are the constructors ofClassType, treated as if they were methods with returntype ClassType.

Among these candidates, the potentially applicable methodsare the notional methods that would be potentiallyapplicable for a method invocation which has arity n,has type arguments TypeArguments, and appears in the sameclass as the method reference expression.

- If the method reference expression has the form 
- ArrayType
-  
- `::`
-  
- `new`
- , a single notional method
-  is
- considered. The method has a single parameter of type 
- `int`
- ,
- returns the 
- ArrayType
- , and has no 
- `throws`
-  clause.
-  If
- n
-  = 1, this is the only potentially applicable
-  method;
- otherwise, there are no potentially
-  applicable
- methods.
- For all other forms, the potentially applicable methods
-  are
- the member methods of the type to search that would
-  be
- potentially applicable for a method invocation which
-  names
- Identifier
- , has arity 
- n
- , has type
-  argument
- TypeArguments
- , and appears in the same class as
-  the
- method reference
-  expression.
- Finally, if there are no potentially applicable methods,
-  then
- there is no compile-time
-  declaration.

Otherwise, given a targeted function type with parameter typesP1, ..., Pn and a set of potentially applicable methods, thecompile-time declaration is selected as follows:

- If the method reference expression has the form
_ReferenceType_ `::`_\[TypeArguments\]__Identifier_, then two searches for a most specific
applicable method are performed. Each search is as specified
in [§15.12.2.2](jls-15.html#jls-15.12.2.2 "15.12.2.2. Phase 1: Identify Matching Arity Methods Applicable by Strict Invocation") through
[§15.12.2.5](jls-15.html#jls-15.12.2.5 "15.12.2.5. Choosing the Most Specific Method"), with the clarifications
below. Each search produces a set of applicable methods and,
possibly, designates a most specific method of the set. In
the case of an error as specified in
[§15.12.2.4](jls-15.html#jls-15.12.2.4 "15.12.2.4. Phase 3: Identify Methods Applicable by Variable Arity Invocation"), the set of applicable
methods is empty. In the case of an error as specified in
[§15.12.2.5](jls-15.html#jls-15.12.2.5 "15.12.2.5. Choosing the Most Specific Method"), there is no most specific
method.

In the first search, the method reference is treated as ifit were an invocation with argument expressions of typesP1, ..., Pn. Type arguments, if any, are given by themethod reference expression.

In the second search, if P1, ..., Pn is not empty andP1 is a subtype of ReferenceType, then the methodreference expression is treated as if it were a methodinvocation expression with argument expressions of typesP2, ..., Pn. If ReferenceType is a raw type, and thereexists a parameterization of this type,G `<`... `>`, that is a supertype of P1, thetype to search is the result of capture conversion( [§5.1.10](jls-5.html#jls-5.1.10)) applied toG `<`... `>`; otherwise, the type to search is thesame as the type of the first search. Type arguments, ifany, are given by the method reference expression.

If the first search produces a most specific method that is`static`, and the set of applicable methods produced by thesecond search contains no non- `static` methods, then thecompile-time declaration is the most specific method of thefirst search.

Otherwise, if the set of applicable methods produced by thefirst search contains no `static` methods, and the secondsearch produces a most specific method that is non- `static`,then the compile-time declaration is the most specificmethod of the second search.

Otherwise, there is no compile-time declaration.

- For all other forms of method reference expression, one
search for a most specific applicable method is
performed. The search is as specified in
[§15.12.2.2](jls-15.html#jls-15.12.2.2 "15.12.2.2. Phase 1: Identify Matching Arity Methods Applicable by Strict Invocation") through
[§15.12.2.5](jls-15.html#jls-15.12.2.5 "15.12.2.5. Choosing the Most Specific Method"), with the clarifications
below.

The method reference is treated as if it were an invocationwith argument expressions of types P1, ..., Pn; the typearguments, if any, are given by the method referenceexpression.

If the search results in an error as specified in[§15.12.2.2](jls-15.html#jls-15.12.2.2) through[§15.12.2.5](jls-15.html#jls-15.12.2.5), or if the most specificapplicable method is `static`, there is no compile-timedeclaration.

Otherwise, the compile-time declaration is the most specificapplicable method.

It is a compile-time error if a method reference expression has theform ReferenceType `::`_\[TypeArguments\]_Identifier,and the compile-time declaration is `static`, and ReferenceType isnot a simple or qualified name ( [§6.2](jls-6.html#jls-6.2)).

It is a compile-time error if the method reference expression has theform `super` `::`\[TypeArguments\]_Identifier or
TypeName . super ::\[TypeArguments\]_Identifier, and the compile-time declaration is `abstract`.

It is a compile-time error if the method reference expression has theform `super` `::`\[TypeArguments\]_Identifier or
TypeName . super ::\[TypeArguments\]_Identifier, and the method reference expression occurs in a staticcontext ( [§8.1.3](jls-8.html#jls-8.1.3)).

It is a compile-time error if the method reference expression has theform TypeName `.` `super` `::`_\[TypeArguments\]_Identifier, and TypeName denotes a class C, and the immediatelyenclosing class or interface declaration of the method referenceexpression is not C or an inner class of C.

It is a compile-time error if the method reference expression has theform TypeName `.` `super` `::`_\[TypeArguments\]_Identifier, and TypeName denotes an interface, and there exists amethod, distinct from the compile-time declaration, that overridesthe compile-time declaration from a direct superclass or directsuperinterface of the class or interface whose declaration immediatelyencloses the method reference expression ( [§8.4.8](jls-8.html#jls-8.4.8),[§9.4.1](jls-9.html#jls-9.4.1)).

It is a compile-time error if the method reference expression is ofthe form ClassType `::`\[TypeArguments\] `new` and acompile-time error would occur when determining an enclosing instancefor ClassType as specified in [§15.9.2](jls-15.html#jls-15.9.2) (treatingthe method reference expression as if it were an unqualified classinstance creation expression).

A method reference expression of the formReferenceType `::`_\[TypeArguments\]_Identifier can beinterpreted in different ways. If Identifier refers to an instancemethod, then the implicit lambda expression has an extra parametercompared to if Identifier refers to a `static` method. It ispossible for ReferenceType to have both kinds of applicable methods,so the search algorithm described above identifies them separately,since there are different parameter types for each case.

An example of ambiguity is:

```
interface Fun<T,R> { R apply(T arg); }

class C {
    int size() { return 0; }
    static int size(Object arg) { return 0; }

    void test() {
        Fun<C, Integer> f1 = C::size;
          // Error: instance method size()
          // or static method size(Object)?
    }
}

```

This ambiguity cannot be resolved by providing anapplicable instance method which is more specific than an applicable`static` method:

```
interface Fun<T,R> { R apply(T arg); }

class C {
    int size() { return 0; }
    static int size(Object arg) { return 0; }
    int size(C arg) { return 0; }

    void test() {
        Fun<C, Integer> f1 = C::size;
          // Error: instance method size()
          // or static method size(Object)?
    }
}

```

The search is smart enough to ignore ambiguities inwhich all the applicable methods (from both searches) are instancemethods:

```
interface Fun<T,R> { R apply(T arg); }

class C {
    int size() { return 0; }
    int size(Object arg) { return 0; }
    int size(C arg) { return 0; }

    void test() {
        Fun<C, Integer> f1 = C::size;
          // OK: reference is to instance method size()
    }
}

```

For convenience, when the name of a generic type isused to refer to an instance method (where the receiver becomes thefirst parameter), the target type is used to determine the typearguments. This facilitates usage like `Pair::first`in place of `Pair<String,Integer>::first`.Similarly, a method reference like `Pair::new` istreated like a "diamond" instance creation ( `new
Pair<>()`). Because the "diamond" is implicit, thisform does not instantiate a raw type; in fact,there is no way to express a reference to the constructor of a rawtype.

For some method reference expressions, there is only one possiblecompile-time declaration with only one possible invocation type ( [§15.12.2.6](jls-15.html#jls-15.12.2.6)), regardless of the targeted functiontype. Such method reference expressions are said to beexact. A method reference expression that is notexact is said to be inexact.

A method reference expression ending with Identifier is exactif it satisfies all of the following:

- If the method reference expression has the form 
- ReferenceType
-  
- `::`
- _
- \[TypeArguments\]_
- Identifier
- ,
-  then
- ReferenceType
-  does not denote a raw
-  type.
- The type to search has exactly one member method with the
-  name
- Identifier
-  that is accessible to the class or interface
-  in
- which the method reference expression
-  appears.
- This method is not variable arity ( 
- [§8.4.1](jls-8.html#jls-8.4.1)
- ).
- If this method is generic ( 
- [§8.4.4](jls-8.html#jls-8.4.4)
- ),
-  then
- the method reference expression provides 
- TypeArguments
- .

A methodreference expression of the form ClassType `::`\[TypeArguments\] `new` is exact if it satisfies all of thefollowing:

- The type denoted by 
- ClassType
-  is not raw, or is a non- 
- `static`
- 
- member type of a raw
-  type.
- The type denoted by 
- ClassType
-  has exactly one constructor
-  that
- is accessible to the class or interface in which the
-  method
- reference expression
-  appears.
- This constructor is not variable
-  arity.
- If this constructor is generic, then the method
-  reference
- expression provides 
- TypeArguments
- .

A methodreference expression of the form ArrayType `::` `new` isalways exact.

### 15.13.2. Type of a Method Reference

A method reference expression is compatible in an assignment context,invocation context, or casting context with a target type T if Tis a functional interface type ( [§9.8](jls-9.html#jls-9.8)) and theexpression is congruent with the function type ofthe ground target type derived from T.

The ground target type is derived from T as follows:

- If T is a wildcard-parameterized functional interface
-  type,
- then the ground target type is the non-wildcard
-  parameterization
- ( 
- [§9.9](jls-9.html#jls-9.9)
- ) of
-  T.
- Otherwise, the ground target type is
-  T.

A method reference expression is congruent with afunction type if both of the following are true:

- The function type identifies a single compile-time
-  declaration
- corresponding to the
-  reference.
- One of the following is
-  true:
- The result of the function type is 
- `void`
- .
- The result of the function type is R, and the result
-  of
- applying capture conversion ( 
- [§5.1.10](jls-5.html#jls-5.1.10)
- )
- to the return type of the invocation
-  type
- ( 
- [§15.12.2.6](jls-15.html#jls-15.12.2.6)
- ) of the chosen
-  compile-time
- declaration is R' (where R is the target type that
-  may
- be used to infer R'), and neither R nor R' is 
- `void`
- ,
- and R' is compatible with R in an assignment
-  context.

If unchecked conversion was necessary for the compile-time declarationto be applicable, and this conversion would cause an unchecked warningin an invocation context, then a compile-time unchecked warning occurs,unless suppressed by `@SuppressWarnings` ( [§9.6.4.5](jls-9.html#jls-9.6.4.5)).

If unchecked conversion was necessary for the return type R',described above, to be compatible with the function type's returntype, R, and this conversion would cause an unchecked warning in anassignment context, then a compile-time unchecked warning occurs,unless suppressed by `@SuppressWarnings`.

If a method reference expression is compatible with a target type T,then the type of the expression, U, is the ground target typederived from T.

It is a compile-time error if any class or interface mentioned byeither U or the function type of U is not accessible( [§6.6](jls-6.html#jls-6.6)) from the class or interface in which themethod reference expression appears.

For each non- `static` member method `m` of U, if the function typeof U has a subsignature of the signature of `m`, then a notionalmethod whose method type is the function type of U is said tooverride `m`, and any compile-time error or unchecked warningspecified in [§8.4.8.3](jls-8.html#jls-8.4.8.3) may occur.

For each checked exception type X listed in the `throws` clause ofthe invocation type of the compile-time declaration, X or asuperclass of X must be mentioned in the `throws` clause of thefunction type of U, or a compile-time error occurs.

The key idea driving the compatibility definitionis that a method reference is compatible if and only if the equivalentlambda expression `(x, y, z) -> exp.<T1,
T2>method(x, y, z)` is compatible. (This is informal, andthere are issues that make it difficult or impossible to formallydefine the semantics in terms of such a rewrite.)

These compatibility rules provide a convenientfacility for converting from one functional interface toanother:

```
Task t = () -> System.out.println("hi");
Runnable r = t::invoke;

```

The implementation may be optimized so that when alambda-derived object is passed around and converted to various types,this does not result in many levels of adaptation logic around thecore lambda body.

Unlike a lambda expression, a method reference canbe congruent with a generic function type (that is, a function typethat has type parameters). This is because the lambda expression wouldneed to be able to declare type parameters, and no syntax supportsthis; while for a method reference, no such declaration isnecessary. For example, the following program is legal:

```

interface ListFactory {
    <T> List<T> make();
}

ListFactory lf  = ArrayList::new;
List<String> ls = lf.make();
List<Number> ln = lf.make();

```

### 15.13.3. Run-Time Evaluation of Method References

At runtime, evaluation of a method reference expression is similar toevaluation of a class instance creation expression, insofar as normalcompletion produces a reference to an object. Evaluation of a methodreference expression is distinct from invocation of the methoditself.

First, if the method reference expression begins with anExpressionName or a Primary, this subexpression is evaluated. Ifthe subexpression evaluates to `null`, a `NullPointerException` is raised, and themethod reference expression completes abruptly. If the subexpressioncompletes abruptly, the method reference expression completes abruptlyfor the same reason.

Next, either a new instance of a class with the properties below isallocated and initialized, or an existing instance of a class with theproperties below is referenced. If a new instance is to be created,but there is insufficient space to allocate the object, evaluation ofthe method reference expression completes abruptly by throwing an`OutOfMemoryError`.

Thevalue of a method reference expression is a reference to an instanceof a class with the following properties:

- The class implements the targeted functional interface type
-  and,
- if the target type is an intersection type, every
-  other
- interface type mentioned in the
-  intersection.
- Where the method reference expression has type U, for
-  each
- non- 
- `static`
-  member method 
- `m`
-  of
-  U:

If the function type of U has a subsignature of the signatureof `m`, then the class declares an invocationmethod that overrides `m`. The invocation method'sbody invokes the referenced method, creates a class instance, orcreates an array, as described below. If the invocation method'sresult is not `void`, then the body returns the result of themethod invocation or object creation, after any necessaryassignment conversions ( [§5.2](jls-5.html#jls-5.2)).

If the erasure of the type of a method being overridden differsin its signature from the erasure of the function type of U,then before the method invocation or object creation, aninvocation method's body checks that each argument value is aninstance of a subclass or subinterface of the erasure of thecorresponding parameter type in the function type of U; ifnot, a `ClassCastException` is thrown.

- The class overrides no other methods of the functional interface
type or other interface types mentioned above, although it may
override methods of the `Object` class.

The body of an invocation method depends on the form of the methodreference expression, as follows:

- If the form is 
- ExpressionName
-  
- `::`
- \[TypeArguments\]_Identifier or Primary ::
- \[TypeArguments\]_
- Identifier
- , then the body of the invocation method has
-  the
- effect of a method invocation expression for a
-  compile-time
- declaration which is the compile-time declaration of the
-  method
- reference expression. Run-time evaluation of the
-  method
- invocation expression is as specified
-  in
- [§15.12.4.3](jls-15.html#jls-15.12.4.3)
- ,
- [§15.12.4.4](jls-15.html#jls-15.12.4.4)
- ,
-  and
- [§15.12.4.5](jls-15.html#jls-15.12.4.5)
- ,
-  where:
- The invocation mode is derived from the compile-time
-  declaration
- as specified in 
- [§15.12.3](jls-15.html#jls-15.12.3)
- .
- The target reference is the value of 
- ExpressionName
-  or
- Primary
- , as determined when the method
-  reference
- expression was
-  evaluated.
- The arguments to the method invocation expression are
-  the
- formal parameters of the invocation
-  method.
- If the form is 
- ReferenceType
-  
- `::`
- _
- \[TypeArguments\]_
- Identifier
- , the body of the invocation method similarly
-  has
- the effect of a method invocation expression for a
-  compile-time
- declaration which is the compile-time declaration of the
-  method
- reference expression. Run-time evaluation of the
-  method
- invocation expression is as specified
-  in
- [§15.12.4.3](jls-15.html#jls-15.12.4.3)
- ,
- [§15.12.4.4](jls-15.html#jls-15.12.4.4)
- ,
-  and
- [§15.12.4.5](jls-15.html#jls-15.12.4.5)
- ,
-  where:
- The invocation mode is derived from the compile-time
-  declaration
- as specified in 
- [§15.12.3](jls-15.html#jls-15.12.3)
- .
- If the compile-time declaration is an instance method,
-  then
- the target reference is the first formal parameter of
-  the
- invocation method. Otherwise, there is no target
-  reference.
- If the compile-time declaration is an instance method,
-  then
- the arguments to the method invocation expression (if
-  any)
- are the second and subsequent formal parameters of
-  the
- invocation method. Otherwise, the arguments to the
-  method
- invocation expression are the formal parameters of
-  the
- invocation
-  method.
- If the form is 
- `super`
-  
- `::`
- \[TypeArguments\]_Identifier or TypeName . super ::
- \[TypeArguments\]_
- Identifier
- , the body of the
-  invocation
- method has the effect of a method invocation expression for
-  a
- compile-time declaration which is the compile-time
-  declaration
- of the method reference expression. Run-time evaluation of
-  the
- method invocation expression is as specified
-  in
- [§15.12.4.3](jls-15.html#jls-15.12.4.3)
- ,
- [§15.12.4.4](jls-15.html#jls-15.12.4.4)
- ,
-  and
- [§15.12.4.5](jls-15.html#jls-15.12.4.5)
- ,
-  where:
- The invocation mode is 
- `super`
- .
- If the method reference expression begins with a 
- TypeName
- 
- that names a class, the target reference is the value
-  of
- TypeName
-  
- `.`
-  
- `this`
-  at the point at which the
-  method
- reference is evaluated. Otherwise, the target reference
-  is
- the value of 
- `this`
-  at the point at which the
-  method
- reference is
-  evaluated.
- The arguments to the method invocation expression are
-  the
- formal parameters of the invocation
-  method.
- If the form is 
- ClassType
-  
- `::`
- \[TypeArguments\]
-  
- `new`
- , the body of the invocation method has the effect of
-  a
- class instance creation expression of the form 
- `new`
- _
- \[TypeArguments\]_
- ClassType
- (A1, ..., An), where
-  the
- arguments A1, ..., An are the formal parameters of
-  the
- invocation method, and
-  where:
- The enclosing instance for the new object, if any,
-  is
- derived from the site of the method reference expression,
-  as
- specified in 
- [§15.9.2](jls-15.html#jls-15.9.2)
- .
- The constructor to invoke is the constructor that corresponds
-  to
- the compile-time declaration of the method
-  reference
- ( 
- [§15.13.1](jls-15.html#jls-15.13.1)
- ).
- If the
-  form
- is 
- Type [] k
-  
- `::`
-  
- `new`
-  (
- k
- ≥ 1), then the body of
-  the
- invocation method has the same effect as an array
-  creation
- expression of the form 
- `new`
-  
- Type [ size
- 
- ] [] k-1
- ,
- where 
- size
-  is the invocation
-  method's
- single parameter. (The
-  notation
- [] k
- 
- indicates a sequence of 
- k
-  bracket
-  pairs.)

If the body of the invocation method has the effect of a methodinvocation expression, then the compile-time parameter types and thecompile-time result of the method invocation are determined asspecified in [§15.12.3](jls-15.html#jls-15.12.3). For the purpose ofdetermining the compile-time result, the method invocation expressionis an expression statement if the invocation method's result is`void`, and the Expression of a `return` statement if the invocationmethod's result is non- `void`.

The timing of method reference expression evaluationis more complex than that of lambda expressions( [§15.27.4](jls-15.html#jls-15.27.4)). When a method reference expressionhas an expression (rather than a type) preceding the `::`separator, that subexpression is evaluated immediately. The result ofevaluation is stored until the method of the corresponding functionalinterface type is invoked; at that point, the result is used as thetarget reference for the invocation. This means the expressionpreceding the `::` separator is evaluated only when theprogram encounters the method reference expression, and is notre-evaluated on subsequent invocations on the functional interfacetype.

It is interesting to contrast the treatment of`null` here with its treatment during method invocation. When a methodinvocation expression is evaluated, it is possible for the Primarythat qualifies the invocation to evaluate to `null` but for no `NullPointerException`to be raised. This occurs when the invoked method is `static` (despitethe syntax of the invocation suggesting an instance method). Since theapplicable method for a method reference expression qualified by aPrimary is prohibited from being `static`( [§15.13.1](jls-15.html#jls-15.13.1)), the evaluation of the methodreference expression is simpler - a `null` Primary always raises a`NullPointerException`.

## 15.14. Postfix Expressions

Postfix expressions includeuses of the postfix `++` and `--` operators. Names arenot considered to be primary expressions ( [§15.8](jls-15.html#jls-15.8)),but are handled separately in the grammar to avoid certainambiguities. They become interchangeable only here, at the level ofprecedence of postfix expressions.

PostfixExpression:

[Primary](jls-15.html#jls-Primary)

[ExpressionName](jls-6.html#jls-ExpressionName)

[PostIncrementExpression](jls-15.html#jls-PostIncrementExpression)

[PostDecrementExpression](jls-15.html#jls-PostDecrementExpression)

### 15.14.1. Expression Names

The rules for evaluatingexpression names are given in [§6.5.6](jls-6.html#jls-6.5.6).

### 15.14.2. Postfix Increment Operator `++`

A postfix expression followed by a `++` operatoris a postfix increment expression.

PostIncrementExpression:

[PostfixExpression](jls-15.html#jls-PostfixExpression) `++`

The result of the postfix expression must be a variable of a type thatis convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to a numeric type, or acompile-time error occurs.

The type of the postfix increment expression is the type of thevariable. The result of the postfix increment expression is not avariable, but a value.

At run time, if evaluation of the operand expression completesabruptly, then the postfix increment expression completes abruptly forthe same reason and no incrementation occurs. Otherwise, the value`1` is added to the value of the variable and the sum is stored backinto the variable. Before the addition, binary numeric promotion( [§5.6](jls-5.html#jls-5.6)) is performed on the value `1` and thevalue of the variable. If necessary, the sum is narrowed by anarrowing primitive conversion ( [§5.1.3](jls-5.html#jls-5.1.3)) and/orsubjected to boxing conversion ( [§5.1.7](jls-5.html#jls-5.1.7)) to thetype of the variable before it is stored. The value of the postfixincrement expression is the value of the variablebefore the new value is stored.

Note that the binary numeric promotion mentionedabove may include unboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

A variable that is declared `final` cannot be incremented because when an access ofsuch a `final` variable is used as an expression, the result is avalue, not a variable. Thus, it cannot be used as the operand of apostfix increment operator.

### 15.14.3. Postfix Decrement Operator `--`

A postfix expression followed by a `--` operatoris a postfix decrement expression.

PostDecrementExpression:

[PostfixExpression](jls-15.html#jls-PostfixExpression) `--`

The result of the postfix expression must be a variable of a type thatis convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to a numeric type, or acompile-time error occurs.

The type of the postfix decrement expression is the type of thevariable. The result of the postfix decrement expression is not avariable, but a value.

At run time, if evaluation of the operand expression completesabruptly, then the postfix decrement expression completes abruptly forthe same reason and no decrementation occurs. Otherwise, the value`1` is subtracted from the value of the variable and the differenceis stored back into the variable. Before the subtraction, binarynumeric promotion ( [§5.6](jls-5.html#jls-5.6)) is performed on thevalue `1` and the value of the variable. If necessary, thedifference is narrowed by a narrowing primitive conversion ( [§5.1.3](jls-5.html#jls-5.1.3)) and/or subjected to boxing conversion ( [§5.1.7](jls-5.html#jls-5.1.7)) to the type of the variable before it isstored. The value of the postfix decrement expression is the value ofthe variable before the new value isstored.

Note that the binary numeric promotion mentionedabove may include unboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

A variable that is declared `final` cannot be decremented because when an access ofsuch a `final` variable is used as an expression, the result is avalue, not a variable. Thus, it cannot be used as the operand of apostfix decrement operator.

## 15.15. Unary Operators

The operators `+`, `-`, `++`, `--`, `~`, `!`,and the cast operator ( [§15.16](jls-15.html#jls-15.16)) are called theunary operators. A unary expression is eithera unary operator applied to an operand, or a `switch` expression( [§15.28](jls-15.html#jls-15.28)).

UnaryExpression:

[PreIncrementExpression](jls-15.html#jls-PreIncrementExpression)

[PreDecrementExpression](jls-15.html#jls-PreDecrementExpression)

`+` [UnaryExpression](jls-15.html#jls-UnaryExpression)

`-` [UnaryExpression](jls-15.html#jls-UnaryExpression)

[UnaryExpressionNotPlusMinus](jls-15.html#jls-UnaryExpressionNotPlusMinus)

PreIncrementExpression:

`++` [UnaryExpression](jls-15.html#jls-UnaryExpression)

PreDecrementExpression:

`--` [UnaryExpression](jls-15.html#jls-UnaryExpression)

UnaryExpressionNotPlusMinus:

[PostfixExpression](jls-15.html#jls-PostfixExpression)

`~` [UnaryExpression](jls-15.html#jls-UnaryExpression)

`!` [UnaryExpression](jls-15.html#jls-UnaryExpression)

[CastExpression](jls-15.html#jls-CastExpression)

[SwitchExpression](jls-15.html#jls-SwitchExpression)

Expressions with unary operators group right-to-left, sothat `-~x` means the sameas `-(~x)`.

This portion of the grammar contains some tricks toavoid two potential syntactic ambiguities.

The first potential ambiguity would arise inexpressions such as `(p)+q`, which looks, to a C orC++ programmer, as though it could be either a cast to type`p` of a unary `+` operating on`q`, or a binary addition of two quantities`p` and `q`. In C and C++, theparser handles this problem by performing a limited amount ofsemantic analysis as it parses, so that it knows whether`p` is the name of a type or the name of a variable.

Java takes a different approach. The result of the`+` operator must be numeric, and all type names involved in castson numeric values are known keywords. Thus, if `p` isa keyword naming a primitive type, then `(p)+q` canmake sense only as a cast of a unary expression. However, if`p` is not a keyword naming a primitive type, then`(p)+q` can make sense only as a binary arithmeticoperation. Similar remarks apply to the `-` operator. The grammarsplits CastExpression into multiple cases to makethis distinction:

CastExpression:

`(` [PrimitiveType](jls-4.html#jls-PrimitiveType) `)` [UnaryExpression](jls-15.html#jls-UnaryExpression)

`(` [ReferenceType](jls-4.html#jls-ReferenceType) { [AdditionalBound](jls-4.html#jls-AdditionalBound)} `)` [UnaryExpressionNotPlusMinus](jls-15.html#jls-UnaryExpressionNotPlusMinus)

`(` [ReferenceType](jls-4.html#jls-ReferenceType) { [AdditionalBound](jls-4.html#jls-AdditionalBound)} `)` [LambdaExpression](jls-15.html#jls-LambdaExpression)

The nonterminal UnaryExpressionincludes all unary operators, but the nonterminalUnaryExpressionNotPlusMinus excludes uses ofall unary operators that could also be binary operators, whichin Java are `+` and `-`.

The second potential ambiguity is that theexpression `(p)++` could, to a C or C++ programmer,appear to be either a postfix increment of a parenthesized expressionor the beginning of a cast, for example,in `(p)++q`. As before, parsers for C and C++ knowwhether `p` is the name of a type or the name of avariable. But a parser using only one-token lookahead and no semanticanalysis during the parse would not be able to tell, when `++`is the lookahead token, whether `(p)` should beconsidered a Primary expression or left alone for laterconsideration as part of a CastExpression.

In Java, the result of the `++` operator mustbe numeric, and all type names involved in casts on numeric values areknown keywords. Thus, if `p` is a keyword naming aprimitive type, then `(p)++` can make sense only as acast of a prefix increment expression, and there had better be anoperand such as `q` following the`++`. However, if `p` is not a keyword naming aprimitive type, then `(p)++` can make sense only as apostfix increment of `p`. Similar remarks apply tothe `--` operator. The nonterminalUnaryExpressionNotPlusMinus thereforealso excludes uses of the prefix operators `++` and`--`.

### 15.15.1. Prefix Increment Operator `++`

A unary expression preceded by a `++` operatoris a prefix increment expression.

The result of the unary expression must be a variable of a type thatis convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to a numeric type, or acompile-time error occurs.

The type of the prefix increment expression is the type of thevariable. The result of the prefix increment expression is not avariable, but a value.

At run time, if evaluation of the operand expression completesabruptly, then the prefix increment expression completes abruptly forthe same reason and no incrementation occurs. Otherwise, the value`1` is added to the value of the variable and the sum is stored backinto the variable. Before the addition, binary numeric promotion( [§5.6](jls-5.html#jls-5.6)) is performed on the value `1` and thevalue of the variable. If necessary, the sum is narrowed by anarrowing primitive conversion ( [§5.1.3](jls-5.html#jls-5.1.3)) and/orsubjected to boxing conversion ( [§5.1.7](jls-5.html#jls-5.1.7)) to thetype of the variable before it is stored. The value of the prefixincrement expression is the value of the variableafter the new value is stored.

Note that the binary numeric promotion mentionedabove may include unboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

A variable that is declared `final` cannot be incremented because when an access ofsuch a `final` variable is used as an expression, the result is avalue, not a variable. Thus, it cannot be used as the operand of aprefix increment operator.

### 15.15.2. Prefix Decrement Operator `--`

A unary expression preceded by a `--` operatoris a prefix decrement expression.

The result of the unary expression must be a variable of a type thatis convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to a numeric type, or acompile-time error occurs.

The type of the prefix decrement expression is the type of thevariable. The result of the prefix decrement expression is not avariable, but a value.

At run time, if evaluation of the operand expression completesabruptly, then the prefix decrement expression completes abruptly forthe same reason and no decrementation occurs. Otherwise, the value`1` is subtracted from the value of the variable and the differenceis stored back into the variable. Before the subtraction, binarynumeric promotion ( [§5.6](jls-5.html#jls-5.6)) is performed on thevalue `1` and the value of the variable. If necessary, thedifference is narrowed by a narrowing primitive conversion ( [§5.1.3](jls-5.html#jls-5.1.3)) and/or subjected to boxing conversion ( [§5.1.7](jls-5.html#jls-5.1.7)) to the type of the variable before it isstored. The value of the prefix decrement expression is the value ofthe variable after the new value isstored.

Note that the binary numeric promotion mentionedabove may include unboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

A variable that is declared `final` cannot be decremented because when an access ofsuch a `final` variable is used as an expression, the result is avalue, not a variable. Thus, it cannot be used as the operand of aprefix decrement operator.

### 15.15.3. Unary Plus Operator `+`

The type of the operand expression of the unary `+` operator mustbe a type that is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to aprimitive numeric type, or a compile-time error occurs.

Unary numeric promotion ( [§5.6](jls-5.html#jls-5.6)) is performed onthe operand. The type of the unary plus expression is the promotedtype of the operand. The result of the unary plus expression is not avariable, but a value, even if the result of the operand expression isa variable.

At run time, the value of the unary plus expression is the promotedvalue of the operand.

### 15.15.4. Unary Minus Operator `-`

The type of the operand expression of the unary `-` operator mustbe a type that is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to aprimitive numeric type, or a compile-time error occurs.

Unary numeric promotion ( [§5.6](jls-5.html#jls-5.6)) is performed onthe operand.

The type of the unary minus expression is the promoted type of theoperand.

At run time, the value of the unary minus expression is the arithmeticnegation of the promoted value of the operand.

For integer values, negation is the same as subtraction from zero. TheJava programming language uses two's-complement representation for integers, and therange of two's-complement values is not symmetric, so negation of themaximum negative `int` or `long` results in that same maximum negativenumber. Overflow occurs in this case, but no exception is thrown. Forall integer values `x`, `-x` equals`(~x)+1`.

For floating-point values, negation is not thesame as subtraction from zero, because if `x` is`+0.0`, then `0.0-x` is`+0.0`, but `-x` is`-0.0`. Unary minus merely inverts the sign of afloating-point number. Special cases of interest:

- If the operand is NaN, the result is NaN. (Recall that NaN has
no sign ( [§4.2.3](jls-4.html#jls-4.2.3 "4.2.3. Floating-Point Types and Values")).)

The Java programming language has not adopted the stronger requirementfrom the 2019 version of the IEEE 754 Standard that negation invertsthe sign bit for all inputs including NaN.

- If the operand is an infinity, the result is the infinity
-  of
- opposite
-  sign.
- If the operand is a zero, the result is the zero of opposite
-  sign.

### 15.15.5. Bitwise Complement Operator `~`

The typeof the operand expression of the unary `~` operatormust be a type that is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to aprimitive integral type, or a compile-time error occurs.

Unarynumeric promotion ( [§5.6](jls-5.html#jls-5.6)) is performed on theoperand. The type of the unary bitwise complement expression is thepromoted type of the operand.

At runtime, the value of the unary bitwise complement expression is thebitwise complement of the promoted value of the operand. In allcases, `~x` equals `(-x)-1`.

### 15.15.6. Logical Complement Operator `!`

The typeof the operand expression of the unary `!` operatormust be `boolean` or `Boolean`, or a compile-time error occurs.

The typeof the unary logical complement expression is `boolean`.

At runtime, the operand is subject to unboxing conversion( [§5.1.8](jls-5.html#jls-5.1.8)) if necessary. The value of the unarylogical complement expression is `true` if the (possibly converted)operand value is `false`, and `false` if the (possibly converted)operand value is `true`.

## 15.16. Cast Expressions

A cast expression converts, at run time, a value of one numeric typeto a similar value of another numeric type; or confirms, at compiletime, that the type of an expression is `boolean`; or checks, at runtime, that a reference value refers to an object either whose class iscompatible with a specified reference type or list of reference types,or which embodies a value of a primitive type.

CastExpression:

`(` [PrimitiveType](jls-4.html#jls-PrimitiveType) `)` [UnaryExpression](jls-15.html#jls-UnaryExpression)

`(` [ReferenceType](jls-4.html#jls-ReferenceType) { [AdditionalBound](jls-4.html#jls-AdditionalBound)} `)` [UnaryExpressionNotPlusMinus](jls-15.html#jls-UnaryExpressionNotPlusMinus)

`(` [ReferenceType](jls-4.html#jls-ReferenceType) { [AdditionalBound](jls-4.html#jls-AdditionalBound)} `)` [LambdaExpression](jls-15.html#jls-LambdaExpression)

The following production from[§4.4](jls-4.html#jls-4.4) is shown here for convenience:

AdditionalBound:

`&` [InterfaceType](jls-4.html#jls-InterfaceType)

The parentheses and the type or list of types theycontain are sometimes called the cast operator.

If the cast operator contains a list of types, that is, aReferenceType followed by one ormore AdditionalBound terms, then all of thefollowing must be true, or a compile-time error occurs:

- ReferenceType
-  must denote a class or interface
-  type.
- The erasures ( 
- [§4.6](jls-4.html#jls-4.6)
- ) of all the listed
-  types
- must be pairwise
-  different.
- No two listed types may be subtypes of
-  different
- parameterizations of the same generic
-  interface.

The target type for the casting context ( [§5.5](jls-5.html#jls-5.5))introduced by the cast expression is either thePrimitiveType or the ReferenceType (if notfollowed by AdditionalBound terms) appearing inthe cast operator, or the intersection type denoted by theReferenceType and AdditionalBound termsappearing in the cast operator.

The type of a cast expression is the result of applying captureconversion ( [§5.1.10](jls-5.html#jls-5.1.10)) to this target type.

Casts can be used to explicitly "tag" a lambda expression or a methodreference expression with a particular target type. To provide anappropriate degree of flexibility, the target type may be a list oftypes denoting an intersection type, provided the intersection inducesa functional interface ( [§9.8](jls-9.html#jls-9.8)).

The result of a cast expression is not a variable, but a value, evenif the result of evaluating the operand expression is a variable.

If the compile-time type of the operand cannot be converted by castingconversion ( [§5.5](jls-5.html#jls-5.5)) to the target type specified bythe cast operator, then a compile-time error occurs.

Otherwise, at run time, the operand value is converted (if necessary)by casting conversion to the target type specified by the cast operator.

A `ClassCastException` is thrown if a cast is found at run time to be impermissible.

Some casts result in an error at compile time. Somecasts can be proven, at compile time, always to be correct at runtime. For example, it is always correct to convert a value of a classtype to the type of its superclass; such a cast should require nospecial action at run time. Finally, some casts cannot be proven to beeither always correct or always incorrect at compile time. Such castsrequire a test at run time. See [§5.5](jls-5.html#jls-5.5) fordetails.

## 15.17. Multiplicative Operators

The operators `*`, `/`, and `%` are calledthe multiplicative operators.

MultiplicativeExpression:

[UnaryExpression](jls-15.html#jls-UnaryExpression)

[MultiplicativeExpression](jls-15.html#jls-MultiplicativeExpression) `*` [UnaryExpression](jls-15.html#jls-UnaryExpression)

[MultiplicativeExpression](jls-15.html#jls-MultiplicativeExpression) `/` [UnaryExpression](jls-15.html#jls-UnaryExpression)

[MultiplicativeExpression](jls-15.html#jls-MultiplicativeExpression) `%` [UnaryExpression](jls-15.html#jls-UnaryExpression)

The multiplicative operators have the same precedence and aresyntactically left-associative (they group left-to-right).

The type of each of the operands of a multiplicative operator must bea type that is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to aprimitive numeric type, or a compile-time error occurs.

Binary numeric promotion is performed on the operands ( [§5.6](jls-5.html#jls-5.6)).

Note that binary numeric promotion may includeunboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

The type of a multiplicative expression is the promoted type of itsoperands.

If the promoted type is `int` or `long`, then integer arithmetic isperformed.

If the promoted type is `float` or `double`, then floating-pointarithmetic is performed.

### 15.17.1. Multiplication Operator `*`

The binary `*` operator performs multiplication,producing the product of its operands.

Multiplication is a commutative operation if the operand expressionshave no side effects.

Integer multiplication is associative when the operands are allof the same type.

Floating-point multiplication is not associative.

If an integer multiplication overflows, then the result is the low-orderbits of the mathematical product as represented in some sufficientlylarge two's-complement format. As a result, if overflow occurs, thenthe sign of the result may not be the same as the sign of themathematical product of the two operand values.

The result of a floating-point multiplication is determined bythe rules of IEEE 754 arithmetic:

- If either operand is NaN, the result is
-  NaN.
- If the result is not NaN, the sign of the result is positive
-  if
- both operands have the same sign, and negative if the
-  operands
- have different
-  signs.
- Multiplication of an infinity by a zero results in
-  NaN.
- Multiplication of an infinity by a finite value results in
-  a
- signed infinity. The sign is determined by the rule stated
-  above.
- In the remaining cases, where neither an infinity nor NaN
-  is
- involved, the exact mathematical product is
-  computed.

If the magnitude of the product is too large to represent,we say the operation overflows; the result is then aninfinity of appropriate sign.

Otherwise, the product is rounded to the nearest representablevalue using the round to nearest rounding policy( [§15.4](jls-15.html#jls-15.4)). The Java programming language requires supportof gradual underflow as defined by IEEE 754.

Despite the fact that overflow, underflow, or loss of informationmay occur, evaluation of a multiplication operator `*`never throws a run-time exception.

### 15.17.2. Division Operator `/`

The binary `/` operator performs division, producing thequotient of its operands. The left-hand operand isthe dividend and the right-hand operand isthe divisor.

Integer division rounds toward `0`. That is, the quotientproduced for operands n and d that are integers after binarynumeric promotion ( [§5.6](jls-5.html#jls-5.6)) is an integer valueq whose magnitude is as large as possible while satisfying\|d⋅q\| ≤ \|n\|. Moreover, q is positivewhen \|n\| ≥ \|d\| and n and d have the same sign,but q is negative when \|n\| ≥ \|d\| and n andd have opposite signs.

There is one special case that does not satisfy this rule: if the dividendis the negative integer of largest possible magnitude for its type,and the divisor is `-1`, then integer overflow occursand the result is equal to the dividend. Despite the overflow, noexception is thrown in this case. On the other hand, if the value ofthe divisor in an integer division is `0`, then an`ArithmeticException` is thrown.

The result of a floating-point division is determined bythe rules of IEEE 754 arithmetic:

- If either operand is NaN, the result is
-  NaN.
- If the result is not NaN, the sign of the result is
-  positive
- if both operands have the same sign, and negative if
-  the
- operands have different
-  signs.
- Division of an infinity by an infinity results in
-  NaN.
- Division of an infinity by a finite value results in
-  a
- signed infinity. The sign is determined by the rule stated
-  above.
- Division of a finite value by an infinity results in a signed
-  zero.
- The sign is determined by the rule stated
-  above.
- Division of a zero by a zero results in NaN; division of
-  zero
- by any other finite value results in a signed zero. The
-  sign
- is determined by the rule stated
-  above.
- Division of a nonzero finite value by a zero results in
-  a
- signed infinity. The sign is determined by the rule stated
-  above.
- In the remaining cases, where neither an infinity nor NaN
-  is
- involved, the exact mathematical quotient is
-  computed.

If the magnitude of the quotient is too large to represent,we say the operation overflows; the result is then aninfinity of appropriate sign.

Otherwise, the quotient is rounded to the nearest representablevalue using the round to nearest rounding policy( [§15.4](jls-15.html#jls-15.4)). The Java programming language requires supportof gradual underflow as defined by IEEE 754.

Despite the fact that overflow, underflow, division by zero, or loss ofinformation may occur, evaluation of a floating-point divisionoperator `/` never throws a run-time exception.

### 15.17.3. Remainder Operator `%`

The binary `%` operator is said to yield the remainder ofits operands from an implied division; the left-hand operand isthe dividend and the right-hand operand isthe divisor.

In C and C++, the remainder operator accepts only integral operands,but in the Java programming language, it also accepts floating-point operands.

The remainder operation for operands that are integers after binarynumeric promotion ( [§5.6](jls-5.html#jls-5.6)) produces a resultvalue such that `(a/b)*b+(a%b)` is equalto `a`.

This identity holds even in the special case that the dividend is thenegative integer of largest possible magnitude for its type and thedivisor is `-1` (the remainderis `0`).

It follows from this rule that the result of the remainder operation canbe negative only if the dividend is negative, and can be positive onlyif the dividend is positive. Moreover, the magnitude of the result isalways less than the magnitude of the divisor.

If the value of the divisor for an integer remainder operatoris `0`, then an `ArithmeticException` is thrown.

Example 15.17.3-1. Integer Remainder Operator

```
class Test1 {
    public static void main(String[] args) {
        int a = 5%3;  // 2
        int b = 5/3;  // 1
        System.out.println("5%3 produces " + a +
                           " (note that 5/3 produces " + b + ")");

        int c = 5%(-3);  // 2
        int d = 5/(-3);  // -1
        System.out.println("5%(-3) produces " + c +
                           " (note that 5/(-3) produces " + d + ")");

        int e = (-5)%3;  // -2
        int f = (-5)/3;  // -1
        System.out.println("(-5)%3 produces " + e +
                           " (note that (-5)/3 produces " + f + ")");

        int g = (-5)%(-3);  // -2
        int h = (-5)/(-3);  // 1
        System.out.println("(-5)%(-3) produces " + g +
                           " (note that (-5)/(-3) produces " + h + ")");
    }
}

```

This program produces the output:

```
5%3 produces 2 (note that 5/3 produces 1)
5%(-3) produces 2 (note that 5/(-3) produces -1)
(-5)%3 produces -2 (note that (-5)/3 produces -1)
(-5)%(-3) produces -2 (note that (-5)/(-3) produces 1)

```

The result of a floating-point remainder operation as computed by the`%` operator is not the same as thatcomputed by the remainder operation in IEEE 754, due to the choice ofrounding policy in the Java programming language ( [§15.4](jls-15.html#jls-15.4)). TheIEEE 754 remainder operation computes the remainder from a roundingdivision, not a truncating division, and so its behavior isnot analogous to that of the usual integerremainder operator. Instead, the Java programming language defines `%` onfloating-point operands to behave in a manner analogous to that of theinteger remainder operator, with an implied division using the roundtoward zero rounding policy; this may be compared with the C libraryfunction `fmod`. The IEEE 754 remainder operation maybe computed by the library routine`Math.IEEEremainder` or`StrictMath.IEEEremainder`.

The result of a floating-point remainder operation is determinedby the following rules, which match IEEE 754 arithmetic exceptfor how the implied division is computed:

- If either operand is NaN, the result is
-  NaN.
- If the result is not NaN, the sign of the result equals
-  the
- sign of the
-  dividend.
- If the dividend is an infinity, or the divisor is a
-  zero,
- or both, the result is
-  NaN.
- If the dividend is finite and the divisor is an
-  infinity,
- the result equals the
-  dividend.
- If the dividend is a zero and the divisor is
-  finite,
- the result equals the
-  dividend.
- In the remaining cases, where neither an infinity, nor a
-  zero,
- nor NaN is involved, the floating-point remainder 
- r
-  from
- the division of a dividend 
- n
-  by a divisor 
- d
-  is
- defined by the mathematical
-  relation
- r
-  = 
- n
-  \- (
- d
- ⋅
- q
- )
- where 
- q
-  is an integer that is negative only if 
- n
- /
- d
- 
- is negative and positive only if 
- n
- /
- d
-  is positive,
-  and
- whose magnitude is as large as possible without exceeding
-  the
- magnitude of the true mathematical quotient of 
- n
-  and 
- d
- .

Evaluation of a floating-point remainder operator `%`never throws a run-time exception, even if the right-handoperand is zero. Overflow, underflow, or loss of precisioncannot occur.

Example 15.17.3-2. Floating-Point Remainder Operator

```
class Test2 {
    public static void main(String[] args) {
        double a = 5.0%3.0;  // 2.0
        System.out.println("5.0%3.0 produces " + a);

        double b = 5.0%(-3.0);  // 2.0
        System.out.println("5.0%(-3.0) produces " + b);

        double c = (-5.0)%3.0;  // -2.0
        System.out.println("(-5.0)%3.0 produces " + c);

        double d = (-5.0)%(-3.0);  // -2.0
        System.out.println("(-5.0)%(-3.0) produces " + d);
    }
}

```

This program produces the output:

```
5.0%3.0 produces 2.0
5.0%(-3.0) produces 2.0
(-5.0)%3.0 produces -2.0
(-5.0)%(-3.0) produces -2.0

```

## 15.18. Additive Operators

The operators `+` and`-` are called the additive operators.

AdditiveExpression:

[MultiplicativeExpression](jls-15.html#jls-MultiplicativeExpression)

[AdditiveExpression](jls-15.html#jls-AdditiveExpression) `+` [MultiplicativeExpression](jls-15.html#jls-MultiplicativeExpression)

[AdditiveExpression](jls-15.html#jls-AdditiveExpression) `-` [MultiplicativeExpression](jls-15.html#jls-MultiplicativeExpression)

Theadditive operators have the same precedence and are syntacticallyleft-associative (they group left-to-right).

If thetype of either operand of a `+` operator is `String`,then the operation is string concatenation.

Otherwise,the type of each of the operands of the `+` operatormust be a type that is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to aprimitive numeric type, or a compile-time error occurs.

In everycase, the type of each of the operands of thebinary `-` operator must be a type that isconvertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to a primitive numeric type,or a compile-time error occurs.

### 15.18.1. String Concatenation Operator `+`

If onlyone operand expression is of type `String`, then string conversion( [§5.1.11](jls-5.html#jls-5.1.11)) is performed on the other operand toproduce a string at run time.

Theresult of string concatenation is a reference to a`String` object that is the concatenation of the two operandstrings. The characters of the left-hand operand precede thecharacters of the right-hand operand in the newly createdstring.

The`String` object is newly created ( [§12.5](jls-12.html#jls-12.5)) unlessthe expression is a constant expression ( [§15.29](jls-15.html#jls-15.29)).

An implementation may choose to perform conversionand concatenation in one step to avoid creating and then discarding anintermediate `String` object. To increase the performance of repeatedstring concatenation, a Java compiler may usethe `StringBuffer` class or a similar technique toreduce the number of intermediate `String` objects that are created byevaluation of an expression.

For primitive types, an implementation may alsooptimize away the creation of a wrapper object by converting directlyfrom a primitive type to a string.

Example 15.18.1-1. String Concatenation

The example expression:

```
"The square root of 2 is " + Math.sqrt(2)

```

produces the result:

```
"The square root of 2 is 1.4142135623730952"

```

The `+` operator is syntacticallyleft-associative, no matter whether it is determined by type analysisto represent string concatenation or numeric addition. In some casescare is required to get the desired result. For example, theexpression:

```
a + b + c

```

is always regarded as meaning:

```
(a + b) + c

```

Therefore the result of the expression:

```
1 + 2 + " fiddlers"

```

is:

```
"3 fiddlers"

```

but the result of:

```
"fiddlers " + 1 + 2

```

is:

```
"fiddlers 12"

```

Example 15.18.1-2. String Concatenation and Conditionals

In this jocular little example:

```
class Bottles {
    static void printSong(Object stuff, int n) {
        String plural = (n == 1) ? "" : "s";
  loop: while (true) {
            System.out.println(n + " bottle" + plural
                    + " of " + stuff + " on the wall,");
            System.out.println(n + " bottle" + plural
                    + " of " + stuff + ";");
            System.out.println("You take one down "
                    + "and pass it around:");
            --n;
            plural = (n == 1) ? "" : "s";
            if (n == 0)
                break loop;
            System.out.println(n + " bottle" + plural
                    + " of " + stuff + " on the wall!");
            System.out.println();
        }
        System.out.println("No bottles of " +
                    stuff + " on the wall!");
    }

    public static void main(String[] args) {
        printSong("slime", 3);
    }
}

```

the method `printSong` will print aversion of a children's song. Popular valuesfor `stuff` include " `pop`" and" `beer`"; the most popular valuefor `n` is `100`. Here is the outputthat results from running the program:

```
3 bottles of slime on the wall,
3 bottles of slime;
You take one down and pass it around:
2 bottles of slime on the wall!

2 bottles of slime on the wall,
2 bottles of slime;
You take one down and pass it around:
1 bottle of slime on the wall!

1 bottle of slime on the wall,
1 bottle of slime;
You take one down and pass it around:
No bottles of slime on the wall!

```

In the code, note the careful conditional generationof the singular " `bottle`" when appropriate ratherthan the plural " `bottles`"; note also how the stringconcatenation operator was used to break the long constantstring:

```
"You take one down and pass it around:"

```

into two pieces to avoid an inconveniently long linein the source code.

### 15.18.2. Additive Operators ( `+` and `-`) for Numeric Types

The binary `+` operator performs addition when applied totwo operands of numeric type, producing the sum of the operands.

The binary `-` operator performs subtraction, producingthe difference of two numeric operands.

Binary numeric promotion is performed on the operands( [§5.6](jls-5.html#jls-5.6)).

Note that binary numeric promotion may includeunboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

The type of an additive expression on numeric operands isthe promoted type of its operands.

If this promoted type is `int` or `long`, then integer arithmetic isperformed.

If this promoted type is `float` or `double`, thenfloating-point arithmetic is performed.

Addition is a commutative operation if the operand expressionshave no side effects.

Integer addition is associative when the operands are all of thesame type.

Floating-point addition is not associative.

If an integer addition overflows, then the result is the low-orderbits of the mathematical sum as represented in some sufficiently largetwo's-complement format. If overflow occurs, then the sign of theresult is not the same as the sign of the mathematical sum of the twooperand values.

The result of a floating-point addition is determined bythe rules of IEEE 754 arithmetic:

- If either operand is NaN, the result is
-  NaN.
- The sum of two infinities of opposite sign is
-  NaN.
- The sum of two infinities of the same sign is the
-  infinity
- of that
-  sign.
- The sum of an infinity and a finite value is equal to
-  the
- infinite
-  operand.
- The sum of two zeros of opposite sign is positive
-  zero.
- The sum of two zeros of the same sign is the
-  zero
- of that
-  sign.
- The sum of a zero and a nonzero finite value is equal
-  to
- the nonzero
-  operand.
- The sum of two nonzero finite values of the same magnitude
-  and
- opposite sign is positive
-  zero.
- In the remaining cases, where neither an infinity, nor a
-  zero,
- nor NaN is involved, and the operands have the same sign
-  or
- have different magnitudes, the exact mathematical sum
-  is
- computed.

If the magnitude of the sum is too large to represent,we say the operation overflows; the result is thenan infinity of appropriate sign.

Otherwise, the sum is rounded to the nearest representable valueusing the round to nearest rounding policy( [§15.4](jls-15.html#jls-15.4)). The Java programming language requires supportof gradual underflow.

The binary `-` operator performs subtraction when appliedto two operands of numeric type, producing the difference of itsoperands; the left-hand operand is the minuendand the right-hand operand is the subtrahend.

For both integer and floating-point subtraction, it is always the casethat `a-b` produces the same resultas `a+(-b)`.

Note that, for integer values, subtraction from zero is the same asnegation. However, for floating-point operands, subtraction from zerois not the same as negation, because if xis `+0.0`, then `0.0-x`is `+0.0`, but `-x`is `-0.0`.

Despite the fact that overflow, underflow, or loss of informationmay occur, evaluation of a numeric additive operator neverthrows a run-time exception.

## 15.19. Shift Operators

The operators `<<` (leftshift), `>>` (signed right shift), and `>>>` (unsigned rightshift) are called the shift operators. Theleft-hand operand of a shift operator is the value to be shifted; theright-hand operand specifies the shift distance.

ShiftExpression:

[AdditiveExpression](jls-15.html#jls-AdditiveExpression)

[ShiftExpression](jls-15.html#jls-ShiftExpression) `<<` [AdditiveExpression](jls-15.html#jls-AdditiveExpression)

[ShiftExpression](jls-15.html#jls-ShiftExpression) `>>` [AdditiveExpression](jls-15.html#jls-AdditiveExpression)

[ShiftExpression](jls-15.html#jls-ShiftExpression) `>>>` [AdditiveExpression](jls-15.html#jls-AdditiveExpression)

The shiftoperators are syntactically left-associative (they groupleft-to-right).

Unarynumeric promotion ( [§5.6](jls-5.html#jls-5.6)) is performed on eachoperand separately. (Binary numeric promotion isnot performed on the operands.)

It is acompile-time error if the type of each of the operands of a shiftoperator, after unary numeric promotion, is not a primitive integraltype.

The typeof the shift expression is the promoted type of the left-handoperand.

If thepromoted type of the left-hand operand is `int`, then only the fivelowest-order bits of the right-hand operand are used as the shiftdistance. It is as if the right-hand operand were subjected to abitwise logical AND operator `&` ( [§15.22.1](jls-15.html#jls-15.22.1))with the mask value `0x1f`( `0b11111`). The shift distance actually used istherefore always in the range `0` to `31`,inclusive.

If thepromoted type of the left-hand operand is `long`, then only the sixlowest-order bits of the right-hand operand are used as the shiftdistance. It is as if the right-hand operand were subjected to abitwise logical AND operator `&` ( [§15.22.1](jls-15.html#jls-15.22.1))with the mask value `0x3f`( `0b111111`). The shift distance actually used istherefore always in the range `0` to `63`,inclusive.

At runtime, shift operations are performed on the two's-complement integerrepresentation of the value of the left operand.

The valueof n `<<` s is n left-shifted s bit positions;this is equivalent (even if overflow occurs) to multiplication by twoto the power s.

The valueof n `>>` s is n right-shifted s bit positionswith sign-extension. The resulting valueis floor(n `/`2_s_). For non-negative values ofn, this is equivalent to truncating integer division, as computedby the integer division operator `/`, by two to the powers.

The valueof n `>>>` s is n right-shifted s bitpositions with zero-extension, where:

- If
- n
-  is positive, then the result is the same as that of 
- n
-  
- `>>`
-  
- s
- .
- If
- n
-  is negative and the type of the left-hand operand is 
- `int`
- ,
- then the result is equal to that of the expression 
- `(`
-  
- n
-  
- `>>`
-  
- s
-  
- `)`
-  
- `+`
-  
- `(`
-  
- `2`
-  
- `<<`
-  
- `~`
-  
- s
-  
- `)`
- .
- If
- n
-  is negative and the type of the left-hand operand
-  is
- `long`
- , then the result is equal to that of
-  the
- expression
- `(`
-  
- n
-  
- `>>`
-  
- s
-  
- `)`
-  
- `+`
-  
- `(`
-  
- `2L`
-  
- `<<`
-  
- `~`
-  
- s
-  
- `)`
- .

The added term `(` `2` `<<` `~` s `)` or `(` `2L` `<<` `~` s `)` cancels out the propagated sign bit.

Note that, because of the implicit masking of theright-hand operand of a shift operator, `~` s asa shift distance is equivalent to `31-` s whenshifting an `int` value and to `63-` s whenshifting a `long` value.

## 15.20. Relational Operators

The numerical comparison operators `<`, `>`,`<=`, and `>=`, and the `instanceof`operator, are called the relational operators.

RelationalExpression:

[ShiftExpression](jls-15.html#jls-ShiftExpression)

[RelationalExpression](jls-15.html#jls-RelationalExpression) `<` [ShiftExpression](jls-15.html#jls-ShiftExpression)

[RelationalExpression](jls-15.html#jls-RelationalExpression) `>` [ShiftExpression](jls-15.html#jls-ShiftExpression)

[RelationalExpression](jls-15.html#jls-RelationalExpression) `<=` [ShiftExpression](jls-15.html#jls-ShiftExpression)

[RelationalExpression](jls-15.html#jls-RelationalExpression) `>=` [ShiftExpression](jls-15.html#jls-ShiftExpression)

[InstanceofExpression](jls-15.html#jls-InstanceofExpression)

The relational operators are syntactically left-associative (theygroup left-to-right).

However, this fact is not useful. Forexample, `a<b<c` parsesas `(a<b)<c`, which is always a compile-timeerror, because the type of `a<b` is always`boolean` and < is not an operator on `boolean` values.

The type of a relational expression is always `boolean`.

### 15.20.1. Numerical Comparison Operators `<`,  `<=`, `>`, and `>=`

The type of each of the operands of a numerical comparison operatormust be a type that is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to aprimitive numeric type, or a compile-time error occurs.

Binary numeric promotion is performed on the operands ( [§5.6](jls-5.html#jls-5.6)).

Note that binary numeric promotion may includeunboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

If the promoted type of the operands is `int` or `long`, then signedinteger comparison is performed.

If the promoted type is `float` or `double`, then floating-pointcomparison is performed.

The result of a floating-point comparison, as determined by thespecification of the IEEE 754 standard, is:

- If either operand is NaN, then the result is
-  false.
- All values other than NaN are ordered, with negative
-  infinity
- less than all finite values, and positive infinity greater
-  than
- all finite
-  values.
- Positive zero and negative zero are considered
-  equal.

For example, `-0.0<0.0` is`false`, but `-0.0<=0.0` is `true`.

Note, however, that the methods`Math.min` and `Math.max` treatnegative zero as being strictly smaller than positive zero.

Subject to these considerations for floating-point numbers, thefollowing rules then hold for integer operands or for floating-pointoperands other than NaN:

- The value produced by the 
- `<`
-  operator is 
- `true`
-  if
-  the
- value of the left-hand operand is less than the value of
-  the
- right-hand operand, and otherwise is 
- `false`
- .
- The value produced by the 
- `<=`
-  operator is 
- `true`
-  if
- the value of the left-hand operand is less than or equal to
-  the
- value of the right-hand operand, and otherwise is 
- `false`
- .
- The value produced by the 
- `>`
-  operator is 
- `true`
-  if
- the value of the left-hand operand is greater than the value
-  of
- the right-hand operand, and otherwise is 
- `false`
- .
- The value produced by the 
- `>=`
-  operator is 
- `true`
- 
- if the value of the left-hand operand is greater than or equal
-  to
- the value of the right-hand operand, and otherwise is 
- `false`
- .

### 15.20.2. The `instanceof` Operator

An `instanceof` expression may perform either type comparison orpattern matching.

InstanceofExpression:

[RelationalExpression](jls-15.html#jls-RelationalExpression) `instanceof` [ReferenceType](jls-4.html#jls-ReferenceType)

[RelationalExpression](jls-15.html#jls-RelationalExpression) `instanceof` [Pattern](jls-14.html#jls-Pattern)

If the operand to the right of the `instanceof` keyword is aReferenceType, then the `instanceof` keyword is the typecomparison operator.

If the operand to the right of the `instanceof` keyword is aPattern, then the `instanceof` keyword is the pattern matchoperator.

The following rules apply when `instanceof` is the type comparisonoperator:

- The type of the expression 
- RelationalExpression
-  must be a
-  reference
- type or the null type, or a compile-time error
-  occurs.
- The 
- RelationalExpression
-  must be downcast compatible with
-  the
- ReferenceType
-  ( 
- [§5.5](jls-5.html#jls-5.5)
- ), or a
-  compile-time
- error
-  occurs.
- At run time, the result of the type comparison operator is
-  determined
- as
-  follows:
- If the value of the 
- RelationalExpression
-  is the null
-  reference
- ( 
- [§4.1](jls-4.html#jls-4.1)
- ), then the result is 
- `false`
- .
- If the value of the 
- RelationalExpression
-  is not the
-  null
- reference, then the result is 
- `true`
-  if the value could be
-  cast
- to the 
- ReferenceType
-  without raising a 
- `ClassCastException`
- , and 
- `false`
- 
- otherwise.

The following rules apply when `instanceof` is the pattern matchoperator:

- The type of the expression 
- RelationalExpression
-  must be a
-  reference
- type or the null type, or a compile-time error
-  occurs.
- The 
- RelationalExpression
-  must be compatible with the 
- Pattern
- 
- ( 
- [§14.30.1](jls-14.html#jls-14.30.1)
- ), or a compile-time
-  error
- occurs.
- If the type of the 
- RelationalExpression
-  is a subtype of
-  the
- type of the 
- Pattern
- , then a compile-time error
-  occurs.
- At run time, the result of the pattern match operator
-  is
- determined as
-  follows:
- If the value of the 
- RelationalExpression
-  is the null
-  reference,
- then the result is 
- `false`
- .
- If the value of the 
- RelationalExpression
-  is not the
-  null
- reference, then the result is 
- `true`
-  if the value
-  matches
- the 
- Pattern
-  ( 
- [§14.30.2](jls-14.html#jls-14.30.2)
- ), and 
- `false`
- 
- otherwise.

A side effect of a `true` result is thatpattern variables declared in Pattern will be initialized.

Example 15.20.2-1. The Type Comparison Operator

```
class Point   { int x, y; }
class Element { int atomicNumber; }
class Test {
    public static void main(String[] args) {
        Point   p = new Point();
        Element e = new Element();
        if (e instanceof Point) {  // compile-time error
            System.out.println("I get your point!");
            p = (Point)e;  // compile-time error
        }
    }
}

```

This program results in two compile-time errors. Thecast `(Point)e` is incorrect because no instanceof `Element` or any of its possible subclasses (noneare shown here) could possibly be an instance of any subclassof `Point`. The `instanceof` expression is incorrectfor exactly the same reason. If, on the other hand, theclass `Point` were a subclassof `Element` (an admittedly strange notion in thisexample):

```

class Point extends Element { int x, y; }

```

then the cast would be possible, though it wouldrequire a run-time check, and the `instanceof` expression would thenbe sensible and valid. The cast `(Point)e` wouldnever raise an exception because it would not be executed if the valueof `e` could not correctly be cast totype `Point`.

Prior to Java SE 16, the ReferenceType operand ofa type comparison operator was required to be reifiable ( [§4.7](jls-4.html#jls-4.7)). This prevented the use of a parameterized typeunless all its type arguments were wildcards. The requirement waslifted in Java SE 16 to allow more parameterized types to be used. Forexample, in the following program, it is legal to test whether themethod parameter `x`, with static type`List<Integer>`, has a more "refined"parameterized type `ArrayList<Integer>` at runtime:

```
import java.util.ArrayList;
import java.util.List;

class Test2 {
    public static void main(String[] args) {
        List<Integer> x = new ArrayList<Integer>();

        if (x instanceof ArrayList<Integer>) {  // OK
            System.out.println("ArrayList of Integers");
        }
        if (x instanceof ArrayList<String>) {  // error
            System.out.println("ArrayList of Strings");
        }
        if (x instanceof ArrayList<Object>) {  // error
            System.out.println("ArrayList of Objects");
        }
    }
}

```

The first `instanceof` expression is legal becausethere is a casting conversion from`List<Integer>` to`ArrayList<Integer>`. However, the second andthird `instanceof` expressions both cause a compile-time error becausethere is no casting conversion from`List<Integer>` to`ArrayList<String>` or`ArrayList<Object>`.

## 15.21. Equality Operators

Theoperators `==` (equal to) and `!=`(not equal to) are called the equalityoperators.

EqualityExpression:

[RelationalExpression](jls-15.html#jls-RelationalExpression)

[EqualityExpression](jls-15.html#jls-EqualityExpression) `==` [RelationalExpression](jls-15.html#jls-RelationalExpression)

[EqualityExpression](jls-15.html#jls-EqualityExpression) `!=` [RelationalExpression](jls-15.html#jls-RelationalExpression)

Theequality operators are syntactically left-associative (they groupleft-to-right).

However, this fact is essentially never useful. Forexample, `a==b==c` parsesas `(a==b)==c`. The result typeof `a==b` is always `boolean`,and `c` must therefore be of type `boolean` or acompile-time error occurs. Thus, `a==b==c` does nottest to see whether `a`, `b`,and `c` are all equal.

The equality operators are commutative if the operand expressionshave no side effects.

The equality operators are analogous to the relational operators exceptfor their lower precedence. Thus, `a<b==c<d` is`true` whenever `a<b` and`c<d` have the same truth value.

Theequality operators may be used to compare two operands that areconvertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to numeric type, or twooperands of type `boolean` or `Boolean`, or two operands that are eachof either reference type or the null type. All other cases result in acompile-time error.

The typeof an equality expression is always `boolean`.

In allcases, `a!=b` produces the same resultas `!(a==b)`.

### 15.21.1. Numerical Equality Operators `==` and `!=`

If the operands of an equality operator are both of numeric type, orone is of numeric type and the other is convertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to numeric type, binary numeric promotion isperformed on the operands ( [§5.6](jls-5.html#jls-5.6)).

Note that binary numeric promotion may includeunboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

If the promoted type of the operands is `int` or `long`, then aninteger equality test is performed.

If the promoted type is `float` or `double`, then a floating-pointequality test is performed.

Floating-point equality testing is performed in accordance with therules of the IEEE 754 standard:

- If either operand is NaN, then the result of `==` is
`false` but the result of `!=` is `true`.

Indeed, the test `x!=x` is `true` if and onlyif the value of `x` is NaN.

The methods `Float.isNaN`and `Double.isNaN` may also be used to testwhether a value is NaN.

- Positive zero and negative zero are considered equal.

For example, `-0.0==0.0` is`true`.

- Otherwise, two distinct floating-point values are considered
unequal by the equality operators.

In particular, there is one value representing positive infinityand one value representing negative infinity; each comparesequal only to itself, and each compares unequal to all othervalues.

Subject to these considerations for floating-point numbers, thefollowing rules then hold for integer operands or for floating-pointoperands other than NaN:

- The value produced by the 
- `==`
-  operator is 
- `true`
-  if
-  the
- value of the left-hand operand is equal to the value of
-  the
- right-hand operand; otherwise, the result is 
- `false`
- .
- The value produced by the 
- `!=`
-  operator is 
- `true`
-  if
-  the
- value of the left-hand operand is not equal to the value of
-  the
- right-hand operand; otherwise, the result is 
- `false`
- .

### 15.21.2. Boolean Equality Operators `==` and `!=`

If theoperands of an equality operator are both of type `boolean`, or if oneoperand is of type `boolean` and the other is of type `Boolean`, thenthe operation is boolean equality.

Theboolean equality operators are associative.

If oneof the operands is of type `Boolean`, it is subjected to unboxingconversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

Theresult of `==` is `true` if the operands (after anyrequired unboxing conversion) are both `true` or both `false`;otherwise, the result is `false`.

Theresult of `!=` is `false` if the operands are both`true` or both `false`; otherwise, the result is `true`.

Thus `!=` behaves the sameas `^` ( [§15.22.2](jls-15.html#jls-15.22.2)) when appliedto `boolean` operands.

### 15.21.3. Reference Equality Operators `==` and `!=`

If the operands of an equality operator are both of either referencetype or the null type, then the operation is object equality.

It is a compile-time error if it is impossible to convert the type ofeither operand to the type of the other by a casting conversion( [§5.5](jls-5.html#jls-5.5)). The run-time values of the two operandswould necessarily be unequal (ignoring the case where both values are`null`).

At run time, the result of `==` is `true` if the operandvalues are both `null` or both refer to the same object or array;otherwise, the result is `false`.

The result of `!=` is `false` if the operand values are both`null` or both refer to the same object or array; otherwise, theresult is `true`.

While `==` may be used to compare references of type `String`,such an equality test determines whether or not the two operandsrefer to the same `String` object. The result is `false` if theoperands are distinct `String` objects, even if they contain thesame sequence of characters ( [§3.10.5](jls-3.html#jls-3.10.5),[§3.10.6](jls-3.html#jls-3.10.6)). The contents of two strings`s` and `t` can be tested forequality by the method invocation `s.equals(t)`.

## 15.22. Bitwise and Logical Operators

The bitwiseoperators and logical operatorsinclude the AND operator `&`, exclusive OR operator `^`, andinclusive OR operator `|`.

AndExpression:

[EqualityExpression](jls-15.html#jls-EqualityExpression)

[AndExpression](jls-15.html#jls-AndExpression) `&` [EqualityExpression](jls-15.html#jls-EqualityExpression)

ExclusiveOrExpression:

[AndExpression](jls-15.html#jls-AndExpression)

[ExclusiveOrExpression](jls-15.html#jls-ExclusiveOrExpression) `^` [AndExpression](jls-15.html#jls-AndExpression)

InclusiveOrExpression:

[ExclusiveOrExpression](jls-15.html#jls-ExclusiveOrExpression)

[InclusiveOrExpression](jls-15.html#jls-InclusiveOrExpression) `|` [ExclusiveOrExpression](jls-15.html#jls-ExclusiveOrExpression)

These operators have different precedence, with `&` havingthe highest precedence and `|` the lowest precedence.

Each of these operators is syntactically left-associative(each groups left-to-right).

Each operator is commutative if the operand expressions haveno side effects.

Each operator is associative.

The bitwise and logical operators may be used to compare twooperands of numeric type or two operands of type `boolean`.All other cases result in a compile-time error.

### 15.22.1. Integer Bitwise Operators `&`, `^`, and `|`

Whenboth operands of an operator `&`,`^`, or `|` are of a type that isconvertible ( [§5.1.8](jls-5.html#jls-5.1.8)) to a primitive integraltype, binary numeric promotion is first performed on the operands( [§5.6](jls-5.html#jls-5.6)).

The typeof the bitwise operator expression is the promoted type of theoperands.

For `&`, the resultvalue is the bitwise AND of the operand values.

For `^`, the result value isthe bitwise exclusive OR of the operand values.

For `|`, the result value isthe bitwise inclusive OR of the operand values.

For example, the result of the expression:

```
0xff00 & 0xf0f0
```

is:

```
0xf000
```

The result of the expression:

```
0xff00 ^ 0xf0f0
```

is:

```
0x0ff0
```

The result of the expression:

```
0xff00 | 0xf0f0
```

is:

```
0xfff0
```

### 15.22.2. Boolean Logical Operators `&`, `^`, and `|`

Whenboth operands of a `&`, `^`,or `|` operator are of type `boolean` or `Boolean`,then the type of the bitwise operator expression is `boolean`. In allcases, the operands are subject to unboxing conversion( [§5.1.8](jls-5.html#jls-5.1.8)) as necessary.

For `&`, the resultvalue is `true` if both operand values are `true`; otherwise, theresult is `false`.

For `^`, the result value is`true` if the operand values are different; otherwise, the result is`false`.

For `|`, the result value is`false` if both operand values are `false`; otherwise, the result is`true`.

## 15.23. Conditional-And Operator `&&`

Theconditional-and operator `&&` is like `&`( [§15.22.2](jls-15.html#jls-15.22.2)), but evaluates its right-hand operandonly if the value of its left-hand operand is `true`.

ConditionalAndExpression:

[InclusiveOrExpression](jls-15.html#jls-InclusiveOrExpression)

[ConditionalAndExpression](jls-15.html#jls-ConditionalAndExpression) `&&` [InclusiveOrExpression](jls-15.html#jls-InclusiveOrExpression)

Theconditional-and operator is syntactically left-associative (it groupsleft-to-right).

Theconditional-and operator is fully associative with respect to bothside effects and result value. That is, for anyexpressions `a`, `b`,and `c`, evaluation of theexpression `((a) &&
(b)) && (c)`produces the same result, with the same side effects occurring in thesame order, as evaluation of theexpression `(a) &&
((b) &&
(c))`.

Eachoperand of the conditional-and operator must be of type `boolean` or`Boolean`, or a compile-time error occurs.

The typeof a conditional-and expression is always `boolean`.

At runtime, the left-hand operand expression is evaluated first; if theresult has type `Boolean`, it is subjected to unboxing conversion( [§5.1.8](jls-5.html#jls-5.1.8)).

If theresulting value is `false`, the value of the conditional-andexpression is `false` and the right-hand operand expression is notevaluated.

If thevalue of the left-hand operand is `true`, then the right-handexpression is evaluated; if the result has type `Boolean`, it issubjected to unboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)). Theresulting value becomes the value of the conditional-andexpression.

Thus,`&&` computes the same result as `&` on`boolean` operands. It differs only in that the right-hand operandexpression is evaluated conditionally rather than always.

## 15.24. Conditional-Or Operator `||`

Theconditional-or operator `||` operator is like `|`( [§15.22.2](jls-15.html#jls-15.22.2)), but evaluates its right-hand operandonly if the value of its left-hand operand is `false`.

ConditionalOrExpression:

[ConditionalAndExpression](jls-15.html#jls-ConditionalAndExpression)

[ConditionalOrExpression](jls-15.html#jls-ConditionalOrExpression) `||` ConditionalAndExpression

Theconditional-or operator is syntactically left-associative (it groupsleft-to-right).

Theconditional-or operator is fully associative with respect to both sideeffects and result value. That is, for anyexpressions `a`, `b`,and `c`, evaluation of theexpression `((a) ||
(b)) || (c)`produces the same result, with the same side effects occurring in thesame order, as evaluation of theexpression `(a) ||
((b) ||
(c))`.

Eachoperand of the conditional-or operator must be of type `boolean` or`Boolean`, or a compile-time error occurs.

The typeof a conditional-or expression is always `boolean`.

At runtime, the left-hand operand expression is evaluated first; if theresult has type `Boolean`, it is subjected to unboxing conversion( [§5.1.8](jls-5.html#jls-5.1.8)).

If theresulting value is `true`, the value of the conditional-or expressionis `true` and the right-hand operand expression is notevaluated.

If thevalue of the left-hand operand is `false`, then the right-handexpression is evaluated; if the result has type `Boolean`, it issubjected to unboxing conversion ( [§5.1.8](jls-5.html#jls-5.1.8)). Theresulting value becomes the value of the conditional-orexpression.

Thus,`||` computes the same result as `|` on `boolean`or `Boolean` operands. It differs only in that the right-hand operandexpression is evaluated conditionally rather than always.

## 15.25. Conditional Operator `? :`

The conditional operator`? :` uses the boolean value of one expression to decide which oftwo other expressions should be evaluated.

ConditionalExpression:

[ConditionalOrExpression](jls-15.html#jls-ConditionalOrExpression)

[ConditionalOrExpression](jls-15.html#jls-ConditionalOrExpression) `?` [Expression](jls-15.html#jls-Expression) `:` [ConditionalExpression](jls-15.html#jls-ConditionalExpression)

[ConditionalOrExpression](jls-15.html#jls-ConditionalOrExpression) `?` [Expression](jls-15.html#jls-Expression) `:` [LambdaExpression](jls-15.html#jls-LambdaExpression)

Theconditional operator is syntactically right-associative (it groupsright-to-left). Thus, `a?b:c?d:e?f:g` means the sameas `a?b:(c?d:(e?f:g))`.

The conditional operator hasthree operand expressions. `?` appears between the first and secondexpressions, and `:` appears between the second and thirdexpressions.

The firstexpression must be of type `boolean` or `Boolean`, or a compile-timeerror occurs.

It is acompile-time error for either the second or the third operandexpression to be an invocation of a `void` method.

In fact, by the grammar of expression statements( [§14.8](jls-14.html#jls-14.8)), it is not permitted for a conditionalexpression to appear in any context where an invocation of a `void`method could appear.

There are three kinds of conditional expressions, classified accordingto the second and third operand expressions: booleanconditional expressions, numeric conditionalexpressions, and reference conditionalexpressions. The classification rules are as follows:

- If both the second and the third operand expressions
are _boolean expressions_, the conditional
expression is a boolean conditional expression.

For the purpose of classifying a conditional, the followingexpressions are boolean expressions:

- An expression of a standalone form ( 
- [§15.2](jls-15.html#jls-15.2)
- )
- that has type 
- `boolean`
-  or 
- `Boolean`
- .
- A parenthesized 
- `boolean`
-  expression
- ( 
- [§15.8.5](jls-15.html#jls-15.8.5)
- ).
- A class instance creation
-  expression
- ( 
- [§15.9](jls-15.html#jls-15.9)
- ) for class 
- `Boolean`
- .
- A method invocation expression ( 
- [§15.12](jls-15.html#jls-15.12)
- )
- for which the chosen most specific
-  method
- ( 
- [§15.12.2.5](jls-15.html#jls-15.12.2.5)
- ) has return type 
- `boolean`
- 
- or 
- `Boolean`
- .

Note that, for a generic method, this is thetype before instantiating the method'stype arguments.

- A 
- `boolean`
-  conditional
-  expression.
- A 
- `switch`
-  expression ( 
- [§15.28](jls-15.html#jls-15.28)
- )
- whose result expressions are all 
- `boolean`
-  expressions.
- If both the second and the third operand
-  expressions
- are 
- numeric expressions
- , the
-  conditional
- expression is a numeric conditional
-  expression.

For the purpose of classifying a conditional, the followingexpressions are numeric expressions:

- An expression of a standalone
-  form
- ( 
- [§15.2](jls-15.html#jls-15.2)
- ) with a type that is
-  convertible
- to a numeric type ( 
- [§4.2](jls-4.html#jls-4.2)
- ,
- [§5.1.8](jls-5.html#jls-5.1.8)
- ).
- A parenthesized numeric
-  expression
- ( 
- [§15.8.5](jls-15.html#jls-15.8.5)
- ).
- A class instance creation
-  expression
- ( 
- [§15.9](jls-15.html#jls-15.9)
- ) for a class that is
-  convertible
- to a numeric
-  type.
- A method invocation expression ( 
- [§15.12](jls-15.html#jls-15.12)
- )
- for which the chosen most specific
-  method
- ( 
- [§15.12.2.5](jls-15.html#jls-15.12.2.5)
- ) has a return type that
-  is
- convertible to a numeric
-  type.

Note that, for a generic method, this is thetype before instantiating the method'stype arguments.

- A numeric conditional
-  expression.
- A 
- `switch`
-  expression ( 
- [§15.28](jls-15.html#jls-15.28)
- )
- whose result expressions are all numeric
-  expressions.
- Otherwise, the conditional expression is a reference
-  conditional
- expression.

The process for determining the type of a conditional expressiondepends on the kind of conditional expression, as outlined in thefollowing sections.

The following tables summarize the rules above by givingthe type of a conditional expression for all possible types of itssecond and third operands. bnp(..) means to apply binary numericpromotion. The form "T \| bnp(..)" is used where one operand is aconstant expression of type `int` and may be representable in typeT, where binary numeric promotion is used if the operand is notrepresentable in type T. The operand type `Object` means anyreference type other than the `null` type and the eight wrapperclasses `Boolean`, `Byte`, `Short`, `Character`, `Integer`, `Long`,`Float`, `Double`.

Table 15.25-A. Conditional expression type (Primitive 3rd operand, Part I)



| 3rd →;2nd ↓ | byte | short | char | int |
| --- | --- | --- | --- | --- |
| `byte` | `byte` | `short` | bnp( `byte`, `char`) | `byte` \\| bnp( `byte`, `int`) |
| `Byte` | `byte` | `short` | bnp( `Byte`, `char`) | `byte` \\| bnp( `Byte`, `int`) |
| `short` | `short` | `short` | bnp( `short`, `char`) | `short` \\| bnp( `short`, `int`) |
| `Short` | `short` | `short` | bnp( `Short`, `char`) | `short` \\| bnp( `Short`, `int`) |
| `char` | bnp( `char`, `byte`) | bnp( `char`, `short`) | `char` | `char` \\| bnp( `char`, `int`) |
| `Character` | bnp( `Character`, `byte`) | bnp( `Character`, `short`) | `char` | `char` \\| bnp( `Character`, `int`) |
| `int` | `byte` \\| bnp( `int`, `byte`) | `short` \\| bnp( `int`, `short`) | `char` \\| bnp( `int`, `char`) | `int` |
| `Integer` | bnp( `Integer`, `byte`) | bnp( `Integer`, `short`) | bnp( `Integer`, `char`) | `int` |
| `long` | bnp( `long`, `byte`) | bnp( `long`, `short`) | bnp( `long`, `char`) | bnp( `long`, `int`) |
| `Long` | bnp( `Long`, `byte`) | bnp( `Long`, `short`) | bnp( `Long`, `char`) | bnp( `Long`, `int`) |
| `float` | bnp( `float`, `byte`) | bnp( `float`, `short`) | bnp( `float`, `char`) | bnp( `float`, `int`) |
| `Float` | bnp( `Float`, `byte`) | bnp( `Float`, `short`) | bnp( `Float`, `char`) | bnp( `Float`, `int`) |
| `double` | bnp( `double`, `byte`) | bnp( `double`, `short`) | bnp( `double`, `char`) | bnp( `double`, `int`) |
| `Double` | bnp( `Double`, `byte`) | bnp( `Double`, `short`) | bnp( `Double`, `char`) | bnp( `Double`, `int`) |
| `boolean` | lub( `Boolean`, `Byte`) | lub( `Boolean`, `Short`) | lub( `Boolean`, `Character`) | lub( `Boolean`, `Integer`) |
| `Boolean` | lub( `Boolean`, `Byte`) | lub( `Boolean`, `Short`) | lub( `Boolean`, `Character`) | lub( `Boolean`, `Integer`) |
| `null` | lub( `null`, `Byte`) | lub( `null`, `Short`) | lub( `null`, `Character`) | lub( `null`, `Integer`) |
| `Object` | lub( `Object`, `Byte`) | lub( `Object`, `Short`) | lub( `Object`, `Character`) | lub( `Object`, `Integer`) |

Table 15.25-B. Conditional expression type (Primitive 3rd operand, Part II)



| 3rd →;2nd ↓ | long | float | double | boolean |
| --- | --- | --- | --- | --- |
| `byte` | bnp( `byte`, `long`) | bnp( `byte`, `float`) | bnp( `byte`, `double`) | lub( `Byte`, `Boolean`) |
| `Byte` | bnp( `Byte`, `long`) | bnp( `Byte`, `float`) | bnp( `Byte`, `double`) | lub( `Byte`, `Boolean`) |
| `short` | bnp( `short`, `long`) | bnp( `short`, `float`) | bnp( `short`, `double`) | lub( `Short`, `Boolean`) |
| `Short` | bnp( `Short`, `long`) | bnp( `Short`, `float`) | bnp( `Short`, `double`) | lub( `Short`, `Boolean`) |
| `char` | bnp( `char`, `long`) | bnp( `char`, `float`) | bnp( `char`, `double`) | lub( `Character`, `Boolean`) |
| `Character` | bnp( `Character`, `long`) | bnp( `Character`, `float`) | bnp( `Character`, `double`) | lub( `Character`, `Boolean`) |
| `int` | bnp( `int`, `long`) | bnp( `int`, `float`) | bnp( `int`, `double`) | lub( `Integer`, `Boolean`) |
| `Integer` | bnp( `Integer`, `long`) | bnp( `Integer`, `float`) | bnp( `Integer`, `double`) | lub( `Integer`, `Boolean`) |
| `long` | `long` | bnp( `long`, `float`) | bnp( `long`, `double`) | lub( `Long`, `Boolean`) |
| `Long` | `long` | bnp( `Long`, `float`) | bnp( `Long`, `double`) | lub( `Long`, `Boolean`) |
| `float` | bnp( `float`, `long`) | `float` | bnp( `float`, `double`) | lub( `Float`, `Boolean`) |
| `Float` | bnp( `Float`, `long`) | `float` | bnp( `Float`, `double`) | lub( `Float`, `Boolean`) |
| `double` | bnp( `double`, `long`) | bnp( `double`, `float`) | `double` | lub( `Double`, `Boolean`) |
| `Double` | bnp( `Double`, `long`) | bnp( `Double`, `float`) | `double` | lub( `Double`, `Boolean`) |
| `boolean` | lub( `Boolean`, `Long`) | lub( `Boolean`, `Float`) | lub( `Boolean`, `Double`) | `boolean` |
| `Boolean` | lub( `Boolean`, `Long`) | lub( `Boolean`, `Float`) | lub( `Boolean`, `Double`) | `boolean` |
| `null` | lub( `null`, `Long`) | lub( `null`, `Float`) | lub( `null`, `Double`) | lub( `null`, `Boolean`) |
| `Object` | lub( `Object`, `Long`) | lub( `Object`, `Float`) | lub( `Object`, `Double`) | lub( `Object`, `Boolean`) |

Table 15.25-C. Conditional expression type (Reference 3rd operand, Part I)



| 3rd →;2nd ↓ | Byte | Short | Character | Integer |
| --- | --- | --- | --- | --- |
| `byte` | `byte` | `short` | bnp( `byte`, `Character`) | bnp( `byte`, `Integer`) |
| `Byte` | `Byte` | `short` | bnp( `Byte`, `Character`) | bnp( `Byte`, `Integer`) |
| `short` | `short` | `short` | bnp( `short`, `Character`) | bnp( `short`, `Integer`) |
| `Short` | `short` | `Short` | bnp( `Short`, `Character`) | bnp( `Short`, `Integer`) |
| `char` | bnp( `char`, `Byte`) | bnp( `char`, `Short`) | `char` | bnp( `char`, `Integer`) |
| `Character` | bnp( `Character`, `Byte`) | bnp( `Character`, `Short`) | `Character` | bnp( `Character`, `Integer`) |
| `int` | `byte` \\| bnp( `int`, `Byte`) | `short` \\| bnp( `int`, `Short`) | `char` \\| bnp( `int`, `Character`) | `int` |
| `Integer` | bnp( `Integer`, `Byte`) | bnp( `Integer`, `Short`) | bnp( `Integer`, `Character`) | `Integer` |
| `long` | bnp( `long`, `Byte`) | bnp( `long`, `Short`) | bnp( `long`, `Character`) | bnp( `long`, `Integer`) |
| `Long` | bnp( `Long`, `Byte`) | bnp( `Long`, `Short`) | bnp( `Long`, `Character`) | bnp( `Long`, `Integer`) |
| `float` | bnp( `float`, `Byte`) | bnp( `float`, `Short`) | bnp( `float`, `Character`) | bnp( `float`, `Integer`) |
| `Float` | bnp( `Float`, `Byte`) | bnp( `Float`, `Short`) | bnp( `Float`, `Character`) | bnp( `Float`, `Integer`) |
| `double` | bnp( `double`, `Byte`) | bnp( `double`, `Short`) | bnp( `double`, `Character`) | bnp( `double`, `Integer`) |
| `Double` | bnp( `Double`, `Byte`) | bnp( `Double`, `Short`) | bnp( `Double`, `Character`) | bnp( `Double`, `Integer`) |
| `boolean` | lub( `Boolean`, `Byte`) | lub( `Boolean`, `Short`) | lub( `Boolean`, `Character`) | lub( `Boolean`, `Integer`) |
| `Boolean` | lub( `Boolean`, `Byte`) | lub( `Boolean`, `Short`) | lub( `Boolean`, `Character`) | lub( `Boolean`, `Integer`) |
| `null` | `Byte` | `Short` | `Character` | `Integer` |
| `Object` | lub( `Object`, `Byte`) | lub( `Object`, `Short`) | lub( `Object`, `Character`) | lub( `Object`, `Integer`) |

Table 15.25-D. Conditional expression type (Reference 3rd operand, Part II)



| 3rd →;2nd ↓ | Long | Float | Double | Boolean |
| --- | --- | --- | --- | --- |
| `byte` | bnp( `byte`, `Long`) | bnp( `byte`, `Float`) | bnp( `byte`, `Double`) | lub( `Byte`, `Boolean`) |
| `Byte` | bnp( `Byte`, `Long`) | bnp( `Byte`, `Float`) | bnp( `Byte`, `Double`) | lub( `Byte`, `Boolean`) |
| `short` | bnp( `short`, `Long`) | bnp( `short`, `Float`) | bnp( `short`, `Double`) | lub( `Short`, `Boolean`) |
| `Short` | bnp( `Short`, `Long`) | bnp( `Short`, `Float`) | bnp( `Short`, `Double`) | lub( `Short`, `Boolean`) |
| `char` | bnp( `char`, `Long`) | bnp( `char`, `Float`) | bnp( `char`, `Double`) | lub( `Character`, `Boolean`) |
| `Character` | bnp( `Character`, `Long`) | bnp( `Character`, `Float`) | bnp( `Character`, `Double`) | lub( `Character`, `Boolean`) |
| `int` | bnp( `int`, `Long`) | bnp( `int`, `Float`) | bnp( `int`, `Double`) | lub( `Integer`, `Boolean`) |
| `Integer` | bnp( `Integer`, `Long`) | bnp( `Integer`, `Float`) | bnp( `Integer`, `Double`) | lub( `Integer`, `Boolean`) |
| `long` | `long` | bnp( `long`, `Float`) | bnp( `long`, `Double`) | lub( `Long`, `Boolean`) |
| `Long` | `Long` | bnp( `Long`, `Float`) | bnp( `Long`, `Double`) | lub( `Long`, `Boolean`) |
| `float` | bnp( `float`, `Long`) | `float` | bnp( `float`, `Double`) | lub( `Float`, `Boolean`) |
| `Float` | bnp( `Float`, `Long`) | `Float` | bnp( `Float`, `Double`) | lub( `Float`, `Boolean`) |
| `double` | bnp( `double`, `Long`) | bnp( `double`, `Float`) | `double` | lub( `Double`, `Boolean`) |
| `Double` | bnp( `Double`, `Long`) | bnp( `Double`, `Float`) | `Double` | lub( `Double`, `Boolean`) |
| `boolean` | lub( `Boolean`, `Long`) | lub( `Boolean`, `Float`) | lub( `Boolean`, `Double`) | `boolean` |
| `Boolean` | lub( `Boolean`, `Long`) | lub( `Boolean`, `Float`) | lub( `Boolean`, `Double`) | `Boolean` |
| `null` | `Long` | `Float` | `Double` | `Boolean` |
| `Object` | lub( `Object`, `Long`) | lub( `Object`, `Float`) | lub( `Object`, `Double`) | lub( `Object`, `Boolean`) |

Table 15.25-E. Conditional expression type (Reference 3rd operand, Part III)



| 3rd →;2nd ↓ | null | Object |
| --- | --- | --- |
| `byte` | lub( `Byte`, `null`) | lub( `Byte`, `Object`) |
| `Byte` | `Byte` | lub( `Byte`, `Object`) |
| `short` | lub( `Short`, `null`) | lub( `Short`, `Object`) |
| `Short` | `Short` | lub( `Short`, `Object`) |
| `char` | lub( `Character`, `null`) | lub( `Character`, `Object`) |
| `Character` | `Character` | lub( `Character`, `Object`) |
| `int` | lub( `Integer`, `null`) | lub( `Integer`, `Object`) |
| `Integer` | `Integer` | lub( `Integer`, `Object`) |
| `long` | lub( `Long`, `null`) | lub( `Long`, `Object`) |
| `Long` | `Long` | lub( `Long`, `Object`) |
| `float` | lub( `Float`, `null`) | lub( `Float`, `Object`) |
| `Float` | `Float` | lub( `Float`, `Object`) |
| `double` | lub( `Double`, `null`) | lub( `Double`, `Object`) |
| `Double` | `Double` | lub( `Double`, `Object`) |
| `boolean` | lub( `Boolean`, `null`) | lub( `Boolean`, `Object`) |
| `Boolean` | `Boolean` | lub( `Boolean`, `Object`) |
| `null` | `null` | lub( `null`, `Object`) |
| `Object` | `Object` | `Object` |

At runtime, the first operand expression of the conditional expression isevaluated first. If necessary, unboxing conversion is performed on theresult.

Theresulting `boolean` value is then used to choose either the second orthe third operand expression:

- If
- the value of the first operand is 
- `true`
- , then the
-  second
- operand expression is
-  chosen.
- If
- the value of the first operand is 
- `false`
- , then the
-  third
- operand expression is
-  chosen.

Thechosen operand expression is then evaluated and the resulting value isconverted to the type of the conditional expression as determined bythe rules stated below.

Thisconversion may include boxing or unboxing conversion( [§5.1.7](jls-5.html#jls-5.1.7), [§5.1.8](jls-5.html#jls-5.1.8)).

Theoperand expression not chosen is not evaluated for that particularevaluation of the conditional expression.

### 15.25.1. Boolean Conditional Expressions

Booleanconditional expressions are standalone expressions( [§15.2](jls-15.html#jls-15.2)).

The typeof a boolean conditional expression is determined as follows:

- If
- the second and third operands are both of type 
- `Boolean`
- ,
-  the
- conditional expression has type 
- `Boolean`
- .
- Otherwise, the conditional
-  expression
- has type 
- `boolean`
- .

### 15.25.2. Numeric Conditional Expressions

Numeric conditional expressions are standalone expressions ( [§15.2](jls-15.html#jls-15.2)).

The type of a numeric conditional expression is determined asfollows:

- If the second and third operands have the same type, then
-  that
- is the type of the conditional
-  expression.
- If one of the second and third operands is of primitive
-  type
- T, and the type of the other is the result of applying
-  boxing
- conversion ( 
- [§5.1.7](jls-5.html#jls-5.1.7)
- ) to T, then the
-  type
- of the conditional expression is
-  T.
- If
- one of the operands is of type 
- `byte`
-  or 
- `Byte`
-  and the other
-  is
- of type 
- `short`
-  or 
- `Short`
- , then the type of the
-  conditional
- expression is 
- `short`
- .
- If one of the operands is of type T where T is 
- `byte`
- ,
- `short`
- , or 
- `char`
- , and the other operand is a
-  constant
- expression ( 
- [§15.29](jls-15.html#jls-15.29)
- ) of type 
- `int`
-  whose
- value is representable in type T, then the type of
-  the
- conditional expression is
-  T.
- If one of the operands is of type T, where T is 
- `Byte`
- ,
- `Short`
- , or 
- `Character`
- , and the other operand is a
-  constant
- expression of type 
- `int`
-  whose value is representable in
-  the
- type U which is the result of applying unboxing
-  conversion
- to T, then the type of the conditional expression is
-  U.
- Otherwise, general numeric
-  promotion
- ( 
- [§5.6](jls-5.html#jls-5.6)
- ) is applied to the second
-  and
- third operands, and the type of the conditional
-  expression
- is the promoted type of the second and third
-  operands.

Note that numeric promotion may include unboxingconversion ( [§5.1.8](jls-5.html#jls-5.1.8)).

### 15.25.3. Reference Conditional Expressions

A reference conditional expression is a poly expression if it appearsin an assignment context or an invocation context( [§5.2](jls-5.html#jls-5.2). [§5.3](jls-5.html#jls-5.3)). Otherwise, itis a standalone expression.

Where a poly reference conditional expression appears in a context ofa particular kind with target type T, its second and third operandexpressions similarly appear in a context of the same kind with targettype T.

A poly reference conditional expression is compatible with a targettype T if its second and third operand expressions are compatiblewith T.

The type of a poly reference conditional expression is the same as itstarget type.

The type of a standalone reference conditional expression isdetermined as follows:

- If the second and third operands have the same type (which
-  may
- be the null type), then that is the type of the
-  conditional
- expression.
- If the type of one of the second and third operands is the
-  null
- type, and the type of the other operand is a reference
-  type,
- then the type of the conditional expression is that
-  reference
- type.
- Otherwise, the second and third operands are of types S1
-  and
- S2 respectively. Let T1 be the type that results
-  from
- applying boxing conversion to S1, and let T2 be the
-  type
- that results from applying boxing conversion to S2. The
-  type
- of the conditional expression is the result of applying
-  capture
- conversion ( 
- [§5.1.10](jls-5.html#jls-5.1.10)
- ) to lub
- (T1,
- T2).

Because reference conditional expressions can bepoly expressions, they can "pass down" context to their operands. Thisallows lambda expressions and method reference expressions to appearas operands:

```
return ... ? (x -> x) : (x -> -x);

```

It also allows use of extra information to improvetype checking of generic method invocations. Prior to Java SE 8, thisassignment was well-typed:

```
List<String> ls = Arrays.asList();

```

but this was not:

```
List<String> ls = ... ? Arrays.asList() : Arrays.asList("a","b");

```

The rules above allow both assignments to beconsidered well-typed.

Note that a reference conditional expression doesnot have to contain a poly expression as anoperand in order to be a poly expression. It is apoly expression simply by virtue of the context in which itappears. For example, in the following code, the conditionalexpression is a poly expression, and each operand is considered to bein an assignment context targeting `Class<? super
Integer>`:

```

Class<? super Integer> choose(boolean b,
                              Class<Integer> c1,
                              Class<Number> c2) {
    return b ? c1 : c2;
}

```

If the conditional expression was not a polyexpression, then a compile-time error would occur, as its type wouldbe lub( `Class<Integer>`,`Class<Number>`) = `Class<? extends
Number>` which is incompatible with the return typeof `choose`.

## 15.26. Assignment Operators

There are 12 assignment operators; all aresyntactically right-associative (they group right-to-left). Thus,`a=b=c` means `a=(b=c)`, whichassigns the value of `c` to `b` andthen assigns the value of `b`to `a`.

AssignmentExpression:

[ConditionalExpression](jls-15.html#jls-ConditionalExpression)

[Assignment](jls-15.html#jls-Assignment)

Assignment:

[LeftHandSide](jls-15.html#jls-LeftHandSide) [AssignmentOperator](jls-15.html#jls-AssignmentOperator) [Expression](jls-15.html#jls-Expression)

LeftHandSide:

[ExpressionName](jls-6.html#jls-ExpressionName)

[FieldAccess](jls-15.html#jls-FieldAccess)

[ArrayAccess](jls-15.html#jls-ArrayAccess)

AssignmentOperator:

(one of)

```
=  *=  /=  %=  +=  -=  <<=  >>=  >>>=  &=  ^=  |=
```

The result of the first operand of an assignment operator must be avariable, or a compile-time error occurs.

This operand may be a named variable, such as a local variable or afield of the current object or class, or it may be a computedvariable, as can result from a field access( [§15.11](jls-15.html#jls-15.11)) or an array access( [§15.10.3](jls-15.html#jls-15.10.3)).

The type of the assignment expression is the type of the variableafter capture conversion ( [§5.1.10](jls-5.html#jls-5.1.10)).

At run time, the result of the assignment expression is the value ofthe variable after the assignment has occurred. The result of anassignment expression is not itself a variable.

A variable that is declared `final` cannot be assigned to (unless itis definitely unassigned ( [§16 ( )](jls-16.html))), because when anaccess of such a `final` variable is used as an expression, the resultis a value, not a variable, and so it cannot be used as the firstoperand of an assignment operator.

### 15.26.1. Simple Assignment Operator `=`

If the type of the right-hand operand is not assignment compatiblewith the type of the variable ( [§5.2](jls-5.html#jls-5.2)), then acompile-time error occurs.

Otherwise, at run time, the expression is evaluated in one of three ways.

If the left-hand operand expression is a field access expression`e` `.` `f` ( [§15.11](jls-15.html#jls-15.11)), possibly enclosed in one ormore pairs of parentheses, then:

- First, the expression 
- `e`
-  is evaluated. If evaluation of 
- `e`
- 
- completes abruptly, the assignment expression completes
-  abruptly
- for the same
-  reason.
- Next, the right hand operand is evaluated. If evaluation of
-  the
- right hand expression completes abruptly, the
-  assignment
- expression completes abruptly for the same
-  reason.
- Then, if the field denoted by 
- `e`
-  
- `.`
-  
- `f`
-  is not 
- `static`
-  and
- the result of the evaluation of 
- `e`
-  above is 
- `null`
- , then
-  a
- `NullPointerException`
-  is
-  thrown.
- Otherwise, the variable denoted by 
- `e`
-  
- `.`
-  
- `f`
-  is assigned
-  the
- value of the right hand operand as computed
-  above.

If the left-hand operand is an array access expression( [§15.10.3](jls-15.html#jls-15.10.3)), possibly enclosed in one or morepairs of parentheses, then:

- First, the array reference subexpression of the
-  left-hand
- operand array access expression is evaluated. If this
-  evaluation
- completes abruptly, then the assignment expression
-  completes
- abruptly for the same reason; the index subexpression (of
-  the
- left-hand operand array access expression) and the
-  right-hand
- operand are not evaluated and no assignment
-  occurs.
- Otherwise, the index subexpression of the left-hand
-  operand
- array access expression is evaluated. If this
-  evaluation
- completes abruptly, then the assignment expression
-  completes
- abruptly for the same reason and the right-hand operand is
-  not
- evaluated and no assignment
-  occurs.
- Otherwise, the right-hand operand is evaluated. If
-  this
- evaluation completes abruptly, then the assignment
-  expression
- completes abruptly for the same reason and no
-  assignment
- occurs.
- Otherwise, if the value of the array reference subexpression
-  is
- `null`
- , then no assignment occurs and a 
- `NullPointerException`
-  is
-  thrown.
- Otherwise, the value of the array reference subexpression
-  indeed
- refers to an array. If the value of the index subexpression
-  is
- less than zero, or greater than or equal to the 
- `length`
-  of
-  the
- array, then no assignment occurs and an 
- `ArrayIndexOutOfBoundsException`
-  is
- thrown.
- Otherwise, the value of the index subexpression is used
-  to
- select a component of the array referred to by the value of
-  the
- array reference
-  subexpression.

This component is a variable; call its type SC. Also, let TCbe the type of the left-hand operand of the assignment operatoras determined at compile time. Then there are twopossibilities:

- If TC is a primitive type, then SC is necessarily the
same as TC.

The value of the right-hand operand is converted to the typeof the selected array component,and the result of the conversion is stored into the arraycomponent.

- If TC is a reference type, then SC may not be the same
as TC, but rather a type that extends or implements
TC.

Let RC be the class of the object referred to by the valueof the right-hand operand at run time.

A Java compiler may be able to prove at compile time thatthe array component will be of type TC exactly (forexample, TC might be `final`). But if a Java compilercannot prove at compile time that the array component willbe of type TC exactly, then a check must be performed atrun time to ensure that the class RC is assignmentcompatible ( [§5.2](jls-5.html#jls-5.2)) with the actual typeSC of the array component.

This check is similar to a narrowing cast( [§5.5](jls-5.html#jls-5.5), [§15.16](jls-15.html#jls-15.16)),except that if the check fails, an `ArrayStoreException` is thrown ratherthan a `ClassCastException`.

If class RC is not assignable to type SC, then noassignment occurs and an `ArrayStoreException` is thrown.

Otherwise, the reference value of the right-hand operand isstored into the selected array component.

Otherwise, three steps are required:

- First, the left-hand operand is evaluated to produce
-  a
- variable. If this evaluation completes abruptly, then
-  the
- assignment expression completes abruptly for the same
-  reason;
- the right-hand operand is not evaluated and no
-  assignment
- occurs.
- Otherwise, the right-hand operand is evaluated. If
-  this
- evaluation completes abruptly, then the assignment
-  expression
- completes abruptly for the same reason and no
-  assignment
- occurs.
- Otherwise, the value of the right-hand operand is converted
-  to
- the type of the left-hand
-  variable,
- and the result of the conversion is stored into the
-  variable.

Example 15.26.1-1. Simple Assignment To An Array Component

```
class ArrayReferenceThrow extends RuntimeException { }
class IndexThrow          extends RuntimeException { }
class RightHandSideThrow  extends RuntimeException { }

class IllustrateSimpleArrayAssignment {
    static Object[] objects = { new Object(), new Object() };
    static Thread[] threads = { new Thread(), new Thread() };

    static Object[] arrayThrow() {
        throw new ArrayReferenceThrow();
    }
    static int indexThrow() {
        throw new IndexThrow();
    }
    static Thread rightThrow() {
        throw new RightHandSideThrow();
    }
    static String name(Object q) {
        String sq = q.getClass().getName();
        int k = sq.lastIndexOf('.');
        return (k < 0) ? sq : sq.substring(k+1);
    }

    static void testFour(Object[] x, int j, Object y) {
        String sx = x == null ? "null" : name(x[0]) + "s";
        String sy = name(y);
        System.out.println();
        try {
            System.out.print(sx + "[throw]=throw => ");
            x[indexThrow()] = rightThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sx + "[throw]=" + sy + " => ");
            x[indexThrow()] = y;
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sx + "[" + j + "]=throw => ");
            x[j] = rightThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sx + "[" + j + "]=" + sy + " => ");
            x[j] = y;
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
    }

    public static void main(String[] args) {
        try {
            System.out.print("throw[throw]=throw => ");
            arrayThrow()[indexThrow()] = rightThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[throw]=Thread => ");
            arrayThrow()[indexThrow()] = new Thread();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[1]=throw => ");
            arrayThrow()[1] = rightThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[1]=Thread => ");
            arrayThrow()[1] = new Thread();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }

        testFour(null, 1, new StringBuffer());
        testFour(null, 9, new Thread());
        testFour(objects, 1, new StringBuffer());
        testFour(objects, 1, new Thread());
        testFour(objects, 9, new StringBuffer());
        testFour(objects, 9, new Thread());
        testFour(threads, 1, new StringBuffer());
        testFour(threads, 1, new Thread());
        testFour(threads, 9, new StringBuffer());
        testFour(threads, 9, new Thread());
    }
}

```

This program produces the output:

```
throw[throw]=throw => ArrayReferenceThrow
throw[throw]=Thread => ArrayReferenceThrow
throw[1]=throw => ArrayReferenceThrow
throw[1]=Thread => ArrayReferenceThrow

null[throw]=throw => IndexThrow
null[throw]=StringBuffer => IndexThrow
null[1]=throw => RightHandSideThrow
null[1]=StringBuffer => NullPointerException

null[throw]=throw => IndexThrow
null[throw]=Thread => IndexThrow
null[9]=throw => RightHandSideThrow
null[9]=Thread => NullPointerException

Objects[throw]=throw => IndexThrow
Objects[throw]=StringBuffer => IndexThrow
Objects[1]=throw => RightHandSideThrow
Objects[1]=StringBuffer => Okay!

Objects[throw]=throw => IndexThrow
Objects[throw]=Thread => IndexThrow
Objects[1]=throw => RightHandSideThrow
Objects[1]=Thread => Okay!

Objects[throw]=throw => IndexThrow
Objects[throw]=StringBuffer => IndexThrow
Objects[9]=throw => RightHandSideThrow
Objects[9]=StringBuffer => ArrayIndexOutOfBoundsException

Objects[throw]=throw => IndexThrow
Objects[throw]=Thread => IndexThrow
Objects[9]=throw => RightHandSideThrow
Objects[9]=Thread => ArrayIndexOutOfBoundsException

Threads[throw]=throw => IndexThrow
Threads[throw]=StringBuffer => IndexThrow
Threads[1]=throw => RightHandSideThrow
Threads[1]=StringBuffer => ArrayStoreException

Threads[throw]=throw => IndexThrow
Threads[throw]=Thread => IndexThrow
Threads[1]=throw => RightHandSideThrow
Threads[1]=Thread => Okay!

Threads[throw]=throw => IndexThrow
Threads[throw]=StringBuffer => IndexThrow
Threads[9]=throw => RightHandSideThrow
Threads[9]=StringBuffer => ArrayIndexOutOfBoundsException

Threads[throw]=throw => IndexThrow
Threads[throw]=Thread => IndexThrow
Threads[9]=throw => RightHandSideThrow
Threads[9]=Thread => ArrayIndexOutOfBoundsException

```

The most interesting case of the lot is thirteenthfrom the end:

```
Threads[1]=StringBuffer => ArrayStoreException

```

which indicates that the attempt to store areference to a `StringBuffer` into an array whosecomponents are of type `Thread` throws an `ArrayStoreException`. The code istype-correct at compile time: the assignment has a left-hand side oftype `Object[]` and a right-hand side of type`Object`. At run time, the first actual argument tomethod `testFour` is a reference to an instance of"array of `Thread`" and the third actual argument is a reference to aninstance of class `StringBuffer`.

### 15.26.2. Compound Assignment Operators

A compound assignment expression of the form `E1 op=
E2` is equivalent to `E1 = (T) ((E1) op
(E2))`, where T is the type of `E1`,except that `E1` is evaluated only once.

For example, the following code is correct:

```
short x = 3;
x += 4.6;

```

and results in `x` having thevalue `7` because it is equivalent to:

```
short x = 3;
x = (short)(x + 4.6);

```

At run time, the expression is evaluated in one of two ways.

If the left-hand operand expression is not an array access expression,then:

- First, the left-hand operand is evaluated to produce
-  a
- variable. If this evaluation completes abruptly, then
-  the
- assignment expression completes abruptly for the same
-  reason;
- the right-hand operand is not evaluated and no
-  assignment
- occurs.
- Otherwise, the value of the left-hand operand is saved and
-  then
- the right-hand operand is evaluated. If this
-  evaluation
- completes abruptly, then the assignment expression
-  completes
- abruptly for the same reason and no assignment
-  occurs.
- Otherwise, the saved value of the left-hand variable and
-  the
- value of the right-hand operand are used to perform the
-  binary
- operation indicated by the compound assignment operator. If
-  this
- operation completes abruptly, then the assignment
-  expression
- completes abruptly for the same reason and no
-  assignment
- occurs.
- Otherwise, the result of the binary operation is converted
-  to
- the type of the left-hand
-  variable,
- and the result of the conversion is stored into the
-  variable.

If the left-hand operand expression is an array access expression( [§15.10.3](jls-15.html#jls-15.10.3)), then:

- First, the array reference subexpression of the
-  left-hand
- operand array access expression is evaluated. If this
-  evaluation
- completes abruptly, then the assignment expression
-  completes
- abruptly for the same reason; the index subexpression (of
-  the
- left-hand operand array access expression) and the
-  right-hand
- operand are not evaluated and no assignment
-  occurs.
- Otherwise, the index subexpression of the left-hand
-  operand
- array access expression is evaluated. If this
-  evaluation
- completes abruptly, then the assignment expression
-  completes
- abruptly for the same reason and the right-hand operand is
-  not
- evaluated and no assignment
-  occurs.
- Otherwise, if the value of the array reference subexpression
-  is
- `null`
- , then no assignment occurs and a 
- `NullPointerException`
-  is
-  thrown.
- Otherwise, the value of the array reference subexpression
-  indeed
- refers to an array. If the value of the index subexpression
-  is
- less than zero, or greater than or equal to the 
- `length`
-  of
-  the
- array, then no assignment occurs and an 
- `ArrayIndexOutOfBoundsException`
-  is
- thrown.
- Otherwise, the value of the index subexpression is used
-  to
- select a component of the array referred to by the value of
-  the
- array reference subexpression. The value of this component
-  is
- saved and then the right-hand operand is evaluated. If
-  this
- evaluation completes abruptly, then the assignment
-  expression
- completes abruptly for the same reason and no
-  assignment
- occurs.

For a simple assignment operator, the evaluationof the right-hand operand occurs before the checks of the arrayreference subexpression and the index subexpression, but for acompound assignment operator, the evaluation of the right-handoperand occurs after these checks.

- Otherwise, consider the array component selected in the
-  previous
- step, whose value was saved. This component is a variable;
-  call
- its type S. Also, let T be the type of the left-hand
-  operand
- of the assignment operator as determined at compile
-  time.
- If T is a primitive type, then S is necessarily the
-  same
- as
-  T.

The saved value of the array component and the value of theright-hand operand are used to perform the binary operationindicated by the compound assignment operator.

If this operation completes abruptly (the only possibilityis an integer division by zero - see [§15.17.2](jls-15.html#jls-15.17.2)),then the assignment expression completes abruptly for thesame reason and no assignment occurs.

Otherwise, the result of the binary operation is convertedto the type of the selected array component, and the result of the conversion is storedinto the array component.

- If T is a reference type, then it must be
`String`. Because class `String` is a `final` class, S
must also be `String`.

Therefore the run-time check that issometimes required for the simple assignment operator isnever required for a compound assignment operator.

The saved value of the array component and the value of theright-hand operand are used to perform the binary operation(string concatenation) indicated by the compound assignmentoperator (which is necessarily `+=`). If thisoperation completes abruptly, then the assignment expressioncompletes abruptly for the same reason and no assignmentoccurs.

Otherwise, the `String` result of the binary operation isstored into the array component.

Example 15.26.2-1. Compound Assignment To An Array Component

```
class ArrayReferenceThrow extends RuntimeException { }
class IndexThrow          extends RuntimeException { }
class RightHandSideThrow  extends RuntimeException { }

class IllustrateCompoundArrayAssignment {
    static String[] strings = { "Simon", "Garfunkel" };
    static double[] doubles = { Math.E, Math.PI };

    static String[] stringsThrow() {
        throw new ArrayReferenceThrow();
    }
    static double[] doublesThrow() {
        throw new ArrayReferenceThrow();
    }
    static int indexThrow() {
        throw new IndexThrow();
    }
    static String stringThrow() {
        throw new RightHandSideThrow();
    }
    static double doubleThrow() {
        throw new RightHandSideThrow();
    }
    static String name(Object q) {
        String sq = q.getClass().getName();
        int k = sq.lastIndexOf('.');
        return (k < 0) ? sq : sq.substring(k+1);
    }

    static void testEight(String[] x, double[] z, int j) {
        String sx = (x == null) ? "null" : "Strings";
        String sz = (z == null) ? "null" : "doubles";
        System.out.println();
        try {
            System.out.print(sx + "[throw]+=throw => ");
            x[indexThrow()] += stringThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sz + "[throw]+=throw => ");
            z[indexThrow()] += doubleThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sx + "[throw]+=\"heh\" => ");
            x[indexThrow()] += "heh";
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sz + "[throw]+=12345 => ");
            z[indexThrow()] += 12345;
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sx + "[" + j + "]+=throw => ");
            x[j] += stringThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sz + "[" + j + "]+=throw => ");
            z[j] += doubleThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sx + "[" + j + "]+=\"heh\" => ");
            x[j] += "heh";
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print(sz + "[" + j + "]+=12345 => ");
            z[j] += 12345;
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
    }

    public static void main(String[] args) {
        try {
            System.out.print("throw[throw]+=throw => ");
            stringsThrow()[indexThrow()] += stringThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[throw]+=throw => ");
            doublesThrow()[indexThrow()] += doubleThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[throw]+=\"heh\" => ");
            stringsThrow()[indexThrow()] += "heh";
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[throw]+=12345 => ");
            doublesThrow()[indexThrow()] += 12345;
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[1]+=throw => ");
            stringsThrow()[1] += stringThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[1]+=throw => ");
            doublesThrow()[1] += doubleThrow();
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[1]+=\"heh\" => ");
            stringsThrow()[1] += "heh";
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        try {
            System.out.print("throw[1]+=12345 => ");
            doublesThrow()[1] += 12345;
            System.out.println("Okay!");
        } catch (Throwable e) { System.out.println(name(e)); }
        testEight(null, null, 1);
        testEight(null, null, 9);
        testEight(strings, doubles, 1);
        testEight(strings, doubles, 9);
    }
}

```

This program produces the output:

```
throw[throw]+=throw => ArrayReferenceThrow
throw[throw]+=throw => ArrayReferenceThrow
throw[throw]+="heh" => ArrayReferenceThrow
throw[throw]+=12345 => ArrayReferenceThrow
throw[1]+=throw => ArrayReferenceThrow
throw[1]+=throw => ArrayReferenceThrow
throw[1]+="heh" => ArrayReferenceThrow
throw[1]+=12345 => ArrayReferenceThrow

null[throw]+=throw => IndexThrow
null[throw]+=throw => IndexThrow
null[throw]+="heh" => IndexThrow
null[throw]+=12345 => IndexThrow
null[1]+=throw => NullPointerException
null[1]+=throw => NullPointerException
null[1]+="heh" => NullPointerException
null[1]+=12345 => NullPointerException

null[throw]+=throw => IndexThrow
null[throw]+=throw => IndexThrow
null[throw]+="heh" => IndexThrow
null[throw]+=12345 => IndexThrow
null[9]+=throw => NullPointerException
null[9]+=throw => NullPointerException
null[9]+="heh" => NullPointerException
null[9]+=12345 => NullPointerException

Strings[throw]+=throw => IndexThrow
doubles[throw]+=throw => IndexThrow
Strings[throw]+="heh" => IndexThrow
doubles[throw]+=12345 => IndexThrow
Strings[1]+=throw => RightHandSideThrow
doubles[1]+=throw => RightHandSideThrow
Strings[1]+="heh" => Okay!
doubles[1]+=12345 => Okay!

Strings[throw]+=throw => IndexThrow
doubles[throw]+=throw => IndexThrow
Strings[throw]+="heh" => IndexThrow
doubles[throw]+=12345 => IndexThrow
Strings[9]+=throw => ArrayIndexOutOfBoundsException
doubles[9]+=throw => ArrayIndexOutOfBoundsException
Strings[9]+="heh" => ArrayIndexOutOfBoundsException
doubles[9]+=12345 => ArrayIndexOutOfBoundsException

```

The most interesting cases of the lot are eleventhand twelfth from the end:

```
Strings[1]+=throw => RightHandSideThrow
doubles[1]+=throw => RightHandSideThrow

```

They are the cases where a right-hand side thatthrows an exception actually gets to throw the exception; moreover,they are the only such cases in the lot. This demonstrates that theevaluation of the right-hand operand indeed occurs after the checksfor a null array reference value and an out-of-bounds indexvalue.

Example 15.26.2-2. Value Of Left-Hand Side Of Compound Assignment Is Saved Before Evaluation Of Right-Hand Side

```
class Test {
    public static void main(String[] args) {
        int k = 1;
        int[] a = { 1 };
        k += (k = 4) * (k + 2);
        a[0] += (a[0] = 4) * (a[0] + 2);
        System.out.println("k==" + k + " and a[0]==" + a[0]);
    }
}

```

This program produces the output:

```
k==25 and a[0]==25

```

The value `1` of `k` is saved bythe compound assignment operator `+=` before itsright-hand operand `(k = 4) * (k + 2)` isevaluated. Evaluation of this right-hand operand thenassigns `4` to `k`, calculates thevalue `6` for `k + 2`, and thenmultiplies `4` by `6` toget `24`. This is added to the saved value `1` toget `25`, which is then storedinto `k` by the `+=` operator. Anidentical analysis applies to the case thatuses `a[0]`.

In short, the statements:

```
k += (k = 4) * (k + 2);
a[0] += (a[0] = 4) * (a[0] + 2);

```

behave in exactly the same manner as thestatements:

```
k = k + (k = 4) * (k + 2);
a[0] = a[0] + (a[0] = 4) * (a[0] + 2);

```

## 15.27. Lambda Expressions

A lambda expression is like a method: it provides a list of formalparameters and a body - an expression or block - expressed in terms ofthose parameters.

LambdaExpression:

[LambdaParameters](jls-15.html#jls-LambdaParameters) `->` [LambdaBody](jls-15.html#jls-LambdaBody)

Lambda expressions are always poly expressions ( [§15.2](jls-15.html#jls-15.2)).

It is a compile-time error if a lambda expression occurs in a programin someplace other than an assignment context( [§5.2](jls-5.html#jls-5.2)), an invocation context( [§5.3](jls-5.html#jls-5.3)), or a casting context( [§5.5](jls-5.html#jls-5.5)).

Evaluation of a lambda expression produces an instance of a functionalinterface ( [§9.8](jls-9.html#jls-9.8)). Lambda expression evaluationdoes not cause the execution of the expression'sbody; instead, this may occur at a later time when an appropriatemethod of the functional interface is invoked.

Here are some examples of lambda expressions:

```

() -> {}                // No parameters; result is void
() -> 42                // No parameters, expression body
() -> null              // No parameters, expression body
() -> { return 42; }    // No parameters, block body with return
() -> { System.gc(); }  // No parameters, void block body

() -> {                 // Complex block body with returns
  if (true) return 12;
  else {
    int result = 15;
    for (int i = 1; i < 10; i++)
      result *= i;
    return result;
  }
}

(int x) -> x+1              // Single declared-type parameter
(int x) -> { return x+1; }  // Single declared-type parameter
(x) -> x+1                  // Single inferred-type parameter
x -> x+1                    // Parentheses optional for
                            // single inferred-type parameter

(String s) -> s.length()      // Single declared-type parameter
(Thread t) -> { t.start(); }  // Single declared-type parameter
s -> s.length()               // Single inferred-type parameter
t -> { t.start(); }           // Single inferred-type parameter

(int x, int y) -> x+y  // Multiple declared-type parameters
(x, y) -> x+y          // Multiple inferred-type parameters
(x, int y) -> x+y    // Illegal: can't mix inferred and declared types
(x, final y) -> x+y  // Illegal: no modifiers with inferred types

```

This syntax has the advantage of minimizing bracketnoise around simple lambda expressions, which is especially beneficialwhen a lambda expression is an argument to a method, or when the bodyis another lambda expression. It also clearly distinguishes betweenits expression and statement forms, which avoids ambiguities orover-reliance on ' `;`' tokens. When some extra bracketing is neededto visually distinguish either the full lambda expression or its bodyexpression, parentheses are naturally supported (just as in othercases in which operator precedence is unclear).

The syntax has some parsing challenges. The Java programming language hasalways required arbitrary lookahead todistinguish between types and expressions after a ' `(`' token:what follows may be a cast or a parenthesized expression. This wasmade worse when generics reused the binary operators ' `<`' and' `>`' in types. Lambda expressions introduce a new possibility:the tokens following ' `(`' may describe a type, an expression, ora lambda parameter list. Some tokens immediately indicate a parameterlist (annotations, `final`); in other cases there are certain patternsthat must be interpreted as parameter lists (two names in a row, a' `,`' not nested inside of ' `<`' and ' `>`'); andsometimes, the decision cannot bemade until a ' `->`' is encountered after a ' `)`'. The simplestway to think of how this might be efficiently parsed is with a statemachine: each state represents a subset of possible interpretations(type, expression, or parameters), and when the machine transitions toa state in which the set is a singleton, the parser knows which caseit is. This does not map very elegantly to a fixed-lookahead grammar,however.

There is no special nullary form: a lambdaexpression with zero arguments is expressed as `() ->
...`. The obvious special-case syntax, `->
...`, does not work because it introduces an ambiguitybetween argument lists and casts: `(x) ->
...`.

Lambda expressions cannot declare type parameters.While it would make sense semantically to do so, the natural syntax(preceding the parameter list with a type parameter list) introducesmessy ambiguities. For example, consider:

```
foo( (x) < y , z > (w) -> v )
```

This could be an invocationof `foo` with one argument (a generic lambda cast totype `x`), or it could be an invocationof `foo` with two arguments, both the results ofcomparisons, the second comparing `z` with a lambdaexpression. (Strictly speaking, a lambda expression is meaningless asan operand to the relational operator `>`, but that is atenuous assumption on which to build the grammar.)

There is a precedent for ambiguity resolutioninvolving casts, which essentially prohibits the use of `-` and`+` following a non-primitive cast ( [§15.15](jls-15.html#jls-15.15)),but to extend that approach to generic lambdas would involve invasivechanges to the grammar.

### 15.27.1. Lambda Parameters

The formal parameters of a lambda expression, if any, are specified byeither a parenthesized list of comma-separated parameter specifiers ora parenthesized list of comma-separated identifiers. In a list ofparameter specifiers, each parameter specifier consists of optionalmodifiers, then a type (or `var`), then an identifier that specifiesthe name of the parameter. In a list of identifiers, each identifierspecifies the name of the parameter.

If a lambda expression has no formal parameters, then an empty pair ofparentheses appears before the `->` and the lambda body.

If a lambda expression has exactly one formal parameter, and theparameter is specified by an identifier instead of a parameterspecifier, then the parentheses around the identifier may be elided.

LambdaParameters:

`(` \[ [LambdaParameterList](jls-15.html#jls-LambdaParameterList)\] `)`

[Identifier](jls-3.html#jls-Identifier)

LambdaParameterList:

[LambdaParameter](jls-15.html#jls-LambdaParameter) { `,` [LambdaParameter](jls-15.html#jls-LambdaParameter)}

[Identifier](jls-3.html#jls-Identifier) { `,` [Identifier](jls-3.html#jls-Identifier)}

LambdaParameter:

{ [VariableModifier](jls-8.html#jls-VariableModifier)} [LambdaParameterType](jls-15.html#jls-LambdaParameterType) [VariableDeclaratorId](jls-8.html#jls-VariableDeclaratorId)

[VariableArityParameter](jls-8.html#jls-VariableArityParameter)

LambdaParameterType:

[UnannType](jls-8.html#jls-UnannType)

`var`

The following productions from[§8.4.1](jls-8.html#jls-8.4.1), [§8.3](jls-8.html#jls-8.3), and[§4.3](jls-4.html#jls-4.3) are shown here for convenience:

VariableArityParameter:

{ [VariableModifier](jls-8.html#jls-VariableModifier)}[UnannType](jls-8.html#jls-UnannType){ [Annotation](jls-9.html#jls-Annotation)}`...` [Identifier](jls-3.html#jls-Identifier)

VariableModifier:

[Annotation](jls-9.html#jls-Annotation)

`final`

VariableDeclaratorId:

[Identifier](jls-3.html#jls-Identifier) \[ [Dims](jls-4.html#jls-Dims)\]

Dims:

{ [Annotation](jls-9.html#jls-Annotation)} `[` `]` {{ [Annotation](jls-9.html#jls-Annotation)} `[` `]`}

A formal parameter of a lambda expression may be declared `final`, orannotated, only if specified by a parameter specifier. If a formalparameter is specified by an identifier instead, then the formalparameter is not `final` and has no annotations.

A formal parameter of a lambda expression may be a variablearity parameter, indicated by an ellipsis following thetype in a parameter specifier. At most one variable arity parameteris permitted for a lambda expression. It is a compile-time error if avariable arity parameter appears anywhere in the list of parameterspecifiers except the last position.

Each formal parameter of a lambda expression has either aninferred type or a declared type:

- If a formal parameter is specified either by a
-  parameter
- specifier that uses 
- `var`
- , or by an identifier instead of
-  a
- parameter specifier, then the formal parameter has an
-  inferred
- type. The type is inferred from the functional interface
-  type
- targeted by the lambda expression ( 
- [§15.27.3](jls-15.html#jls-15.27.3)
- ).
- If a formal parameter is specified by a parameter specifier that
-  does
- not use 
- `var`
- , then the formal parameter has a declared type.
-  The
- declared type is determined as
-  follows:
- If the formal parameter is not a variable arity parameter,
-  then
- the declared type is denoted by 
- UnannType
- 
- if no bracket pairs appear in 
- UnannType
- 
- and 
- VariableDeclaratorId
- , and specified
-  by
- [§10.2](jls-10.html#jls-10.2)
-  otherwise.
- If the formal parameter is a variable arity parameter,
-  then
- the declared type is an array type specified
-  by
- [§10.2](jls-10.html#jls-10.2)
- .

No distinction is made between the following lambdaparameter lists:

```
(int... x) -> BODY
(int[] x) -> BODY

```

Either can be used, whether the functionalinterface's `abstract` method is fixed arity or variable arity. (This isconsistent with the rules for method overriding.) Since lambdaexpressions are never directly invoked, using `int...`for the formal parameter where the functional interfaceuses `int[]` can have no impact on the surroundingprogram. In a lambda body, a variable arity parameter is treated justlike an array-typed parameter.

A lambda expression where all the formal parameters have declaredtypes is said to be explicitly typed. A lambdaexpression where all the formal parameters have inferred types is saidto be implicitly typed. A lambda expression withno formal parameters is explicitly typed.

If a lambda expression is implicitly typed, then itslambda body is interpreted according to the context in which itappears. Specifically, the types of expressions in the body, and thechecked exceptions thrown by the body, and the type correctness ofcode in the body all depend on the types inferred for the formalparameters. This implies that inference of formal parameter types mustoccur "before" attempting to type-check the lambda body.

It is a compile-time error if a lambda expression declares a formalparameter with a declared type and a formalparameter with an inferred type.

This rule prevents a mix of inferred and declared types in the formalparameters, such as `(x, int y) -> BODY`or `(var x, int y) -> BODY`. Note that if all theformal parameters have inferred types, the grammar prevents a mix ofidentifiers and `var` parameter specifiers, such as `(x, var
y) -> BODY` or `(var x, y) -> BODY`.

The rules concerning annotation modifiers for a formal parameter declarationare specified in [§9.7.4](jls-9.html#jls-9.7.4) and[§9.7.5](jls-9.html#jls-9.7.5).

It is a compile-time error if `final` appears more than once as amodifier for a formal parameter declaration.

It is a compile-time error if the LambdaParameterTypeof a formal parameter is `var` and the VariableDeclaratorIdof the same formal parameter has one or more bracket pairs.

The scope and shadowing of a formal parameter is specifiedin [§6.3](jls-6.html#jls-6.3) and [§6.4](jls-6.html#jls-6.4).

References to a formal parameter from a nested class or interface,or a nested lambda expression, are restricted, as specified in[§6.5.6.1](jls-6.html#jls-6.5.6.1).

It is a compile-time error for a lambda expression to declare twoformal parameters with the same name. (That is, their declarationsmention the same Identifier.)

In Java SE 8, the use of `_` as the name of a lambdaparameter was forbidden, and its use discouraged as the name for otherkinds of variable ( [§4.12.3](jls-4.html#jls-4.12.3)). As of Java SE 9,`_` is a keyword ( [§3.9](jls-3.html#jls-3.9)) so it cannot beused as a variable name in any context.

It is a compile-time error if a formal parameter that is declared`final` is assigned to within the body of the lambda expression.

When the lambda expression is invoked (via a method invocationexpression ( [§15.12](jls-15.html#jls-15.12))), the values of the actualargument expressions initialize newly created parameter variables,each of the declared or inferred type, before execution of the lambdabody. The Identifier that appears in theLambdaParameter or directly in theLambdaParameterList orLambdaParameters may be used as a simple namein the lambda body to refer to the formal parameter.

### 15.27.2. Lambda Body

A lambda body is either a single expression or a block ( [§14.2](jls-14.html#jls-14.2)). Like a method body, a lambda body describescode that will be executed whenever an invocation occurs.

LambdaBody:

[Expression](jls-15.html#jls-Expression)

[Block](jls-14.html#jls-Block)

Unlike code appearing in anonymous class declarations, the meaning ofnames and the `this` and `super` keywords appearing in a lambda body,along with the accessibility of referenced declarations, are the same asin the surrounding context (except that lambda parameters introduce newnames).

The transparency of `this` (both explicit andimplicit) in the body of a lambda expression - that is, treating itthe same as in the surrounding context - allows more flexibility forimplementations, and prevents the meaning of unqualified names in thebody from being dependent on overload resolution.

Practically speaking, it is unusual for a lambdaexpression to need to talk about itself (either to call itselfrecursively or to invoke its other methods), while it is more commonto want to use names to refer to things in the enclosing class thatwould otherwise be shadowed ( `this`, `toString()`).If it is necessary for a lambda expression to refer to itself (as ifvia `this`), a method reference or an anonymous inner class should beused instead.

A block lambda body is void-compatible if everyreturn statement in the block has the form `return` `;`.

A block lambda body is value-compatible if itcannot complete normally ( [§14.22](jls-14.html#jls-14.22)) and everyreturn statement in the block has the form `return` Expression `;`.

It is a compile-time error if a block lambda body is neithervoid-compatible nor value-compatible.

In a value-compatible block lambda body, the resultexpressions are any expressions that may produce aninvocation's value. Specifically, for each statement of the form`return` Expression `;` contained by the body, the Expressionis a result expression.

The following lambda bodies arevoid-compatible:

```
() -> {}
() -> { System.out.println("done"); }

```

These are value-compatible:

```
() -> { return "done"; }
() -> { if (...) return 1; else return 0; }

```

These are both:

```
() -> { throw new RuntimeException(); }
() -> { while (true); }

```

This is neither:

```
() -> { if (...) return "done"; System.out.println("done"); }

```

The handling of void/value-compatible and themeaning of names in the body jointly serve to minimize the dependencyon a particular target type in the given context, which is useful bothfor implementations and for programmer comprehension. Whileexpressions can be assigned different types during overload resolutiondepending on the target type, the meaning of unqualified names and thebasic structure of the lambda body do not change.

Note that the void/value-compatible definition isnot a strictly structural property: "can complete normally" depends onthe values of constant expressions, and these may include names thatreference constant variables.

Any local variable, formal parameter, or exception parameter used butnot declared in a lambda expression must either be `final` or effectivelyfinal ( [§4.12.4](jls-4.html#jls-4.12.4)), as specified in[§6.5.6.1](jls-6.html#jls-6.5.6.1).

Any local variable used but not declared in a lambda body must bedefinitely assigned ( [§16 ( )](jls-16.html)) before the lambda body,or a compile-time error occurs.

Similar rules on variable use apply in the body ofan inner class ( [§8.1.3](jls-8.html#jls-8.1.3)). The restriction toeffectively final variables prohibits access to dynamically-changinglocal variables, whose capture would likely introduce concurrencyproblems. Compared to the `final` restriction, it reduces theclerical burden on programmers.

The restriction to effectively final variablesincludes standard loop variables, but not enhanced- `for` loopvariables, which are treated as distinct for each iteration of theloop ( [§14.14.2](jls-14.html#jls-14.14.2)).

The following lambda bodies demonstrate use ofeffectively final variables.

```

void m1(int x) {
    int y = 1;
    foo(() -> x+y);
    // Legal: x and y are both effectively final.
}

void m2(int x) {
    int y;
    y = 1;
    foo(() -> x+y);
    // Legal: x and y are both effectively final.
}

void m3(int x) {
    int y;
    if (...) y = 1;
    foo(() -> x+y);
    // Illegal: y is effectively final, but not definitely assigned.
}

void m4(int x) {
    int y;
    if (...) y = 1; else y = 2;
    foo(() -> x+y);
    // Legal: x and y are both effectively final.
}

```

```

void m5(int x) {
    int y;
    if (...) y = 1;
    y = 2;
    foo(() -> x+y);
    // Illegal: y is not effectively final.
}

void m6(int x) {
    foo(() -> x+1);
    x++;
    // Illegal: x is not effectively final.
}

void m7(int x) {
    foo(() -> x=1);
    // Illegal: x is not effectively final.
}

void m8() {
    int y;
    foo(() -> y=1);
    // Illegal: y is not definitely assigned before the lambda.
}

void m9(String[] arr) {
    for (String s : arr) {
        foo(() -> s);
        // Legal: s is effectively final
        // (it is a new variable on each iteration)
    }
}

void m10(String[] arr) {
    for (int i = 0; i < arr.length; i++) {
        foo(() -> arr[i]);
        // Illegal: i is not effectively final
        // (it is not final, and is incremented)
    }
}

```

### 15.27.3. Type of a Lambda Expression

A lambda expression is compatible in an assignment context, invocationcontext, or casting context with a target type T if T is afunctional interface type ( [§9.8](jls-9.html#jls-9.8)) and theexpression is congruent with the function type ofthe ground target type derived from T.

The ground target type is derived from T asfollows:

- If T is a wildcard-parameterized functional interface type
-  and
- the lambda expression is explicitly typed, then the
-  ground
- target type is inferred as described
-  in
- [§18.5.3](jls-18.html#jls-18.5.3)
- .
- If T is a wildcard-parameterized functional interface type
-  and
- the lambda expression is implicitly typed, then the
-  ground
- target type is the non-wildcard
-  parameterization
- ( 
- [§9.9](jls-9.html#jls-9.9)
- ) of
-  T.
- Otherwise, the ground target type is
-  T.

A lambda expression is congruent with a functiontype if all of the following are true:

- The function type has no type
-  parameters.
- The number of lambda parameters is the same as the number
-  of
- parameter types of the function
-  type.
- If the lambda expression is explicitly typed, its
-  formal
- parameter types are the same as the parameter types of
-  the
- function
-  type.
- If the lambda parameters are assumed to have the same types
-  as
- the function type's parameter types,
-  then:
- If the function type's result is 
- `void`
- , the lambda body
-  is
- either a statement expression ( 
- [§14.8](jls-14.html#jls-14.8)
- )
- or a 
- `void`
- -compatible
-  block.
- If the function type's result is a (non- 
- `void`
- ) type
-  R,
- then either (i) the lambda body is an expression that
-  is
- compatible with R in an assignment context, or (ii)
-  the
- lambda body is a value-compatible block, and each
-  result
- expression ( 
- [§15.27.2](jls-15.html#jls-15.27.2)
- ) is
-  compatible
- with R in an assignment
-  context.

If a lambda expression is compatible with a target type T, then thetype of the expression, U, is the ground target type derived fromT.

It is a compile-time error if any class or interface mentioned byeither U or the function type of U is not accessible( [§6.6](jls-6.html#jls-6.6)) from the class or interface in which thelambda expression appears.

For each non- `static` member method `m` of U, if the function typeof U has a subsignature of the signature of `m`, then a notionalmethod whose method type is the function type of U is deemed tooverride `m`, and any compile-time error or unchecked warningspecified in [§8.4.8.3](jls-8.html#jls-8.4.8.3) may occur.

A checked exception that can be thrown in the body of the lambdaexpression may cause a compile-time error, as specified in[§11.2.3](jls-11.html#jls-11.2.3).

The parameter types of explicitly typed lambdas arerequired to exactly match those of the function type. While it wouldbe possible to be more flexible - allow boxing or contravariance, forexample - this kind of generality seems unnecessary, and isinconsistent with the way overriding works in class declarations. Aprogrammer ought to know exactly what function type is being targetedwhen writing a lambda expression, so the programmer should thus knowexactly what signature must be overridden. (This is not the case formethod references, so more flexibility is allowed when they are used.)In addition, more flexibility with parameter types would add to thecomplexity of type inference and overload resolution.

Note that while boxing is not allowed in a strictinvocation context, boxing of lambda result expressionsis always allowed - that is, the resultexpression appears in an assignment context, regardless of the contextenclosing the lambda expression. However, if an explicitly typedlambda expression is an argument to an overloaded method, a methodsignature that avoids boxing or unboxing the lambda result ispreferred by the most specific check( [§15.12.2.5](jls-15.html#jls-15.12.2.5)).

If the body of a lambda is a statement expression(that is, an expression that would be allowed to stand alone as astatement), it is compatible with a `void`-producing function type;any result is simply discarded. So, for example, both of the followingare legal:

```
// Predicate has a boolean result
java.util.function.Predicate<String> p = s -> list.add(s);
// Consumer has a void result
java.util.function.Consumer<String> c = s -> list.add(s);

```

Generally speaking, a lambda of the form`(` `)` `->` expr,where expr is a statement expression, isinterpreted as either `(` `)` `->` `{` `return` expr `;` `}` or `(` `)` `->` `{` expr `;` `}`, dependingon the target type.

### 15.27.4. Run-Time Evaluation of Lambda Expressions

At runtime, evaluation of a lambda expression is similar to evaluation of aclass instance creation expression, insofar as normal completionproduces a reference to an object. Evaluation of a lambda expressionis distinct from execution of the lambda body.

Eithera new instance of a class with the properties below is allocated andinitialized, or an existing instance of a class with the propertiesbelow is referenced. If a new instance is to be created, but there isinsufficient space to allocate the object, evaluation of the lambdaexpression completes abruptly by throwing an `OutOfMemoryError`.

This implies that the identity of the result of evaluating a lambdaexpression (or, of serializing and deserializing a lambda expression)is unpredictable, and therefore identity-sensitive operations (such asreference equality ( [§15.21.3](jls-15.html#jls-15.21.3)), object locking( [§14.19](jls-14.html#jls-14.19)), and the`System.identityHashCode` method) may producedifferent results in different implementations of the Java programming language, oreven upon different lambda expression evaluations in the sameimplementation.

Thevalue of a lambda expression is a reference to an instance of a classwith the following properties:

- The class implements the targeted functional interface type
-  and,
- if the target type is an intersection type, every
-  other
- interface type mentioned in the
-  intersection.
- Where the lambda expression has type U, for each non- 
- `static`
- 
- member method 
- `m`
-  of
-  U:

If the function type of U has a subsignature of the signatureof `m`, then the class declares a method that overrides `m`. Themethod's body has the effect of evaluating the lambda body, ifit is an expression, or of executing the lambda body, if it is ablock; if a result is expected, it is returned from themethod.

If the erasure of the type of a method being overridden differsin its signature from the erasure of the function type of U,then before evaluating or executing the lambda body, themethod's body checks that each argument value is an instance ofa subclass or subinterface of the erasure of the correspondingparameter type in the function type of U; if not, a `ClassCastException` isthrown.

- The class overrides no other methods of the targeted functional
interface type or other interface types mentioned above,
although it may override methods of the `Object` class.

These rules are meant to offer flexibility toimplementations of the Java programming language, in that:

- A new object need not be allocated on
-  every
- evaluation.
- Objects produced by different lambda
-  expressions
- need not belong to different classes (if the bodies
-  are
- identical, for
-  example).
- Every object produced by evaluation need
-  not
- belong to the same class (captured local variables might
-  be
- inlined, for
-  example).
- If an "existing instance" is available, it
-  need
- not have been created at a previous lambda evaluation (it
-  might
- have been allocated during the enclosing class's
-  initialization,
- for
-  example).

If the targeted functional interface type is asubtype of `java.io.Serializable`, the resulting object will automatically bean instance of a serializable class. Making an object derived from alambda expression serializable can have extra run time overhead andsecurity implications, so lambda-derived objects are not required tobe serializable "by default".

## 15.28. `switch` Expressions

A `switch` expression transfers control to one of several statementsor expressions, depending on the value of an expression; all possiblevalues of that expression must be handled, and all of the severalstatements and expressions must produce a value for the result of the`switch` expression.

SwitchExpression:

`switch` `(` [Expression](jls-15.html#jls-Expression) `)` [SwitchBlock](jls-14.html#jls-SwitchBlock)

The Expression is called the selector expression.The type of the selector expression must be `char`, `byte`, `short`, `int`,`Character`, `Byte`, `Short`, `Integer`, `String`, or an enum type( [§8.9](jls-8.html#jls-8.9)), or a compile-time error occurs.

The body of both a `switch` expression and a`switch` statement ( [§14.11](jls-14.html#jls-14.11)) is called aswitch block. General rules which apply to allswitch blocks, whether they appear in `switch` expressions or `switch`statements, are given in [§14.11.1](jls-14.html#jls-14.11.1). The followingproductions from [§14.11.1](jls-14.html#jls-14.11.1) are shown here forconvenience:

SwitchBlock:

`{` [SwitchRule](jls-14.html#jls-SwitchRule) { [SwitchRule](jls-14.html#jls-SwitchRule)}`}`

`{`{ [SwitchBlockStatementGroup](jls-14.html#jls-SwitchBlockStatementGroup)}{ [SwitchLabel](jls-14.html#jls-SwitchLabel) `:`}`}`

SwitchRule:

[SwitchLabel](jls-14.html#jls-SwitchLabel) `->` [Expression](jls-15.html#jls-Expression) `;`

[SwitchLabel](jls-14.html#jls-SwitchLabel) `->` [Block](jls-14.html#jls-Block)

[SwitchLabel](jls-14.html#jls-SwitchLabel) `->` [ThrowStatement](jls-14.html#jls-ThrowStatement)

SwitchBlockStatementGroup:

[SwitchLabel](jls-14.html#jls-SwitchLabel) `:` { [SwitchLabel](jls-14.html#jls-SwitchLabel) `:`} [BlockStatements](jls-14.html#jls-BlockStatements)

SwitchLabel:

`case` [CaseConstant](jls-14.html#jls-CaseConstant) { `,` [CaseConstant](jls-14.html#jls-CaseConstant)}

`default`

CaseConstant:

[ConditionalExpression](jls-15.html#jls-ConditionalExpression)

### 15.28.1. The Switch Block of a `switch` Expression

In addition to the general rules for switch blocks( [§14.11.1](jls-14.html#jls-14.11.1)), there are further rules forswitch blocks in `switch` expressions. Namely, all of the followingmust be true for the switch block of a `switch` expression,or a compile-time error occurs:

- If the type of the selector expression is not an enum
-  type,
- then there is exactly one 
- `default`
-  label associated
-  with
- the switch
-  block.
- If the type of the selector expression is an enum
-  type,
- then (i) the set of the 
- `case`
-  constants associated with
-  the
- switch block includes every enum constant of the enum
-  type,
- and (ii) at most one 
- `default`
-  label is associated with
-  the
- switch
-  block.

A `default` label is permitted, but not required,when the `case` labels cover all the enum constants.

- If the switch block consists of switch rules, then any
-  switch
- rule block cannot complete normally ( 
- [§14.22](jls-14.html#jls-14.22)
- ).
- If the switch block consists of switch labeled statement
-  groups,
- then the last statement in the switch block cannot
-  complete
- normally, and the switch block does not have any switch
-  labels
- after the last switch labeled statement
-  group.

`switch` expressions cannot have empty switch blocks,unlike `switch` statements. Furthermore, `switch` expressions differ from`switch` statements in terms of which expressions may appear to the rightof an arrow ( `->`) in the switch block, that is, which expressions maybe used as switch rule expressions. In a `switch`expression, any expression may be used as a switch rule expression, butin a `switch` statement, only a statement expression may be used( [§14.11.1](jls-14.html#jls-14.11.1)).

The result expressions of a `switch` expressionare determined as follows:

If the switch block consists of switch rules,then each switch rule is considered in turn:

- If the switch rule is of the
-  form
- `...`
-  
- `->`
-  
- Expression
-  
- `;`
- 
- then 
- Expression
-  is a result expression of
-  the
- `switch`
-  expression.
- If the switch rule is of the form 
- `...`
-  
- `->`
-  
- Block
- 
- then every expression which is immediately contained in
-  a
- `yield`
-  statement in 
- Block
-  whose yield target is
-  the
- given 
- `switch`
-  expression, is a result
-  expression
- of the 
- `switch`
-  expression.
- If the switch block consists of switch labeled statement
-  groups,
- then every expression immediately contained in a 
- `yield`
-  statement
- in the switch block whose yield target is the given 
- `switch`
-  expression,
- is a result expression of the 
- `switch`
-  expression.

It is a compile-time error if a `switch` expression has no result expressions.

A `switch` expression is a poly expression if it appears in anassignment context or an invocation context ( [§5.2](jls-5.html#jls-5.2),[§5.3](jls-5.html#jls-5.3)). Otherwise, it is a standalone expression.

Where a poly `switch` expression appears in a context of a particular kindwith target type T, its result expressions similarly appear in acontext of the same kind with target type T.

A poly `switch` expression is compatible with a target type T if eachof its result expressions is compatible with T.

The type of a poly `switch` expression is the same as its target type.

The type of a standalone `switch` expression is determined as follows:

- If the result expressions all have the same
-  type
- (which may be the null type ( 
- [§4.1](jls-4.html#jls-4.1)
- )),
- then that is the type of the 
- `switch`
-  expression.
- Otherwise, if the type of each result expression is 
- `boolean`
-  or
- `Boolean`
- , then an unboxing conversion ( 
- [§5.1.8](jls-5.html#jls-5.1.8)
- )
- is applied to each result expression of type 
- `Boolean`
- ,
- and the 
- `switch`
-  expression has type 
- `boolean`
- .
- Otherwise, if the type of each result expression
-  is
- convertible to a numeric type ( 
- [§5.1.8](jls-5.html#jls-5.1.8)
- ),
- then the type of the 
- `switch`
-  expression is the result
-  of
- general numeric promotion ( 
- [§5.6](jls-5.html#jls-5.6)
- )
- applied to the result
-  expressions.
- Otherwise, boxing conversion ( 
- [§5.1.7](jls-5.html#jls-5.1.7)
- )
-  is
- applied to each result expression that has a primitive
-  type,
- after which the type of the 
- `switch`
-  expression is the
-  result
- of applying capture conversion ( 
- [§5.1.10](jls-5.html#jls-5.1.10)
- )
- to the least upper bound ( 
- [§4.10.4](jls-4.html#jls-4.10.4)
- )
- of the types of the result
-  expressions.

### 15.28.2. Run-Time Evaluation of `switch` Expressions

A `switch` expression is evaluated by first evaluating theselector expression. Then:

- If evaluation of the selector expression completes
-  abruptly,
- then the 
- `switch`
-  expression completes abruptly for
-  the
- same
-  reason.
- Otherwise, if the result of evaluating the selector expression
-  is
- `null`
- , then a 
- `NullPointerException`
-  is thrown and the entire 
- `switch`
-  expression
- completes abruptly for that
-  reason.
- Otherwise, if the result of evaluating the selector
-  expression
- is of type 
- `Character`
- , 
- `Byte`
- , 
- `Short`
- , or 
- `Integer`
- ,
- it is subjected to unboxing conversion ( 
- [§5.1.8](jls-5.html#jls-5.1.8)
- ).
- If this conversion completes abruptly, then the entire 
- `switch`
- 
- expression completes abruptly for the same
-  reason.

If evaluation of the selector expression completes normally and theresult is non- `null`, and the subsequent unboxing conversion (if any)completes normally, then evaluation of the `switch` expression continuesby determining if a switch label associated with the switch block matchesthe value of the selector expression ( [§14.11.1](jls-14.html#jls-14.11.1)).Then:

- If no switch label matches, then an 
- `IncompatibleClassChangeError`
-  is thrown and
-  the
- entire 
- `switch`
-  expression completes abruptly for that
-  reason.
- If a switch label matches, then one of the following
-  applies:
- If it is the switch label for a switch rule expression,
-  then
- the expression is evaluated. If the result of evaluation
-  is
- a value, then the 
- `switch`
-  expression completes
-  normally
- with the same
-  value.
- If it is the switch label for a switch rule
-  block,
- then the block is executed. If this block completes
-  normally,
- then the 
- `switch`
-  expression completes
-  normally.
- If it is the switch label for a switch rule 
- `throw`
-  statement,
- then the 
- `throw`
-  statement is
-  executed.
- Otherwise, all the statements in the switch block after
-  the
- matching switch label are executed in order. If these
-  statements
- complete normally, then the 
- `switch`
-  expression
-  completes
- normally.

If execution of any statement or expression in the switch blockcompletes abruptly, it is handled as follows:

- If execution of an expression completes abruptly, then
-  the
- `switch`
-  expression completes abruptly for the same
-  reason.
- If execution of a statement completes abruptly because of
-  a
- `yield`
-  with value V, then the 
- `switch`
-  expression
-  completes
- normally and the value of the 
- `switch`
-  expression is
-  V.
- If execution of a statement completes abruptly for any
-  reason
- other than a 
- `yield`
-  with a value, then the 
- `switch`
-  expression
- completes abruptly for the same
-  reason.

## 15.29. Constant Expressions

ConstantExpression:

[Expression](jls-15.html#jls-Expression)

A constant expression is an expression denoting avalue of primitive type or a `String` that does not complete abruptlyand is composed using only the following:

- Literals of primitive type ( 
- [§3.10.1](jls-3.html#jls-3.10.1)
- ,
- [§3.10.2](jls-3.html#jls-3.10.2)
- , 
- [§3.10.3](jls-3.html#jls-3.10.3)
- ,
- [§3.10.4](jls-3.html#jls-3.10.4)
- ), string
-  literals
- ( 
- [§3.10.5](jls-3.html#jls-3.10.5)
- ), and text
-  blocks
- ( 
- [§3.10.6](jls-3.html#jls-3.10.6)
- )
- Casts to primitive types and casts to type 
- `String`
- 
- ( 
- [§15.16](jls-15.html#jls-15.16)
- )
- The unary operators 
- `+`
- , 
- `-`
- , 
- `~`
- , and 
- `!`
-  
- (but
- not 
- `++`
-  or 
- `--`
- ) ( 
- [§15.15.3](jls-15.html#jls-15.15.3)
- ,
- [§15.15.4](jls-15.html#jls-15.15.4)
- , 
- [§15.15.5](jls-15.html#jls-15.15.5)
- ,
- [§15.15.6](jls-15.html#jls-15.15.6)
- )
- The multiplicative operators 
- `*`
- , 
- `/`
- ,
-  and
- `%`
-  ( 
- [§15.17](jls-15.html#jls-15.17)
- )
- The additive operators 
- `+`
-  and 
- `-`
- 
- ( 
- [§15.18](jls-15.html#jls-15.18)
- )
- The shift operators 
- `<<`
- , 
- `>>`
- , and 
- `>>>`
- 
- ( 
- [§15.19](jls-15.html#jls-15.19)
- )
- The relational operators 
- `<`
- , 
- `<=`
- ,
- `>`
- , and 
- `>=`
-  (but
-  not
- `instanceof`
- ) ( 
- [§15.20](jls-15.html#jls-15.20)
- )
- The equality operators 
- `==`
-  and 
- `!=`
- 
- ( 
- [§15.21](jls-15.html#jls-15.21)
- )
- The bitwise and logical operators 
- `&`
- , 
- `^`
- , and 
- `|`
- 
- ( 
- [§15.22](jls-15.html#jls-15.22)
- )
- The conditional-and operator 
- `&&`
-  and the
-  conditional-or
- operator 
- `||`
-  ( 
- [§15.23](jls-15.html#jls-15.23)
- ,
- [§15.24](jls-15.html#jls-15.24)
- )
- The ternary conditional operator 
- `? :`
- 
- ( 
- [§15.25](jls-15.html#jls-15.25)
- )
- Parenthesized expressions ( 
- [§15.8.5](jls-15.html#jls-15.8.5)
- )
-  whose
- contained expression is a constant
-  expression.
- Simple names ( 
- [§6.5.6.1](jls-6.html#jls-6.5.6.1)
- ) that refer
-  to
- constant variables ( 
- [§4.12.4](jls-4.html#jls-4.12.4)
- ).
- Qualified names ( 
- [§6.5.6.2](jls-6.html#jls-6.5.6.2)
- ) of the
-  form
- TypeName
-  
- `.`
-  
- Identifier
-  that refer to constant
-  variables
- ( 
- [§4.12.4](jls-4.html#jls-4.12.4)
- ).

Constant expressions of type `String` are always "interned" so as toshare unique instances, using the method`String.intern`.

Constant expressions are used as `case` labels in `switch` statementsand `switch` expressions ( [§14.11](jls-14.html#jls-14.11), [§15.28](jls-15.html#jls-15.28)) and have a special significance in assignmentcontexts ( [§5.2](jls-5.html#jls-5.2)) and the initialization of a classor interface ( [§12.4.2](jls-12.html#jls-12.4.2)). They may also govern theability of a `while`, `do`, or `for` statement to complete normally( [§14.22](jls-14.html#jls-14.22)), and the type of a conditional operator`? :` with numeric operands.

Example 15.29-1. Constant Expressions

```
true
(short)(1*2*3*4*5*6)
Integer.MAX_VALUE / 2
2.0 * Math.PI
"The integer " + Long.MAX_VALUE + " is mighty big."

```




