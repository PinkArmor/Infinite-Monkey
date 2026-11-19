Servlet Authentication Architecture :: Spring Security

## SecurityContextHolder

At the heart of Spring Security’s authentication model is the `SecurityContextHolder`.It contains the [SecurityContext](#servlet-authentication-securitycontext).

The `SecurityContextHolder` is where Spring Security stores the details of who is [authenticated](../../features/authentication/index.html#authentication).Spring Security does not care how the `SecurityContextHolder` is populated.If it contains a value, it is used as the currently authenticated user.

The simplest way to indicate a user is authenticated is to set the `SecurityContextHolder` directly:

Setting `SecurityContextHolder`

- Java
- Kotlin

```
SecurityContext context = SecurityContextHolder.createEmptyContext(); (1)
Authentication authentication =
    new TestingAuthenticationToken("username", "password", "ROLE_USER"); (2)
context.setAuthentication(authentication);

SecurityContextHolder.setContext(context); (3)
```

```
val context: SecurityContext = SecurityContextHolder.createEmptyContext() (1)
val authentication: Authentication = TestingAuthenticationToken("username", "password", "ROLE_USER") (2)
context.authentication = authentication

SecurityContextHolder.setContext(context) (3)
```



| 1 | We start by creating an empty `SecurityContext`.<br>You should create a new `SecurityContext` instance instead of using `SecurityContextHolder.getContext().setAuthentication(authentication)` to avoid race conditions across multiple threads. |
| --- | --- |
| 2 | Next, we create a new [](#servlet-authentication-authentication) object.<br>Spring Security does not care what type of `Authentication` implementation is set on the `SecurityContext`.<br>Here, we use `TestingAuthenticationToken`, because it is very simple.<br>A more common production scenario is `UsernamePasswordAuthenticationToken(userDetails, password, authorities)`. |
| 3 | Finally, we set the `SecurityContext` on the `SecurityContextHolder`.<br>Spring Security uses this information for [authorization](../authorization/index.html#servlet-authorization). |

To obtain information about the authenticated principal, access the `SecurityContextHolder`.

Access Currently Authenticated User

- Java
- Kotlin

```
SecurityContext context = SecurityContextHolder.getContext();
Authentication authentication = context.getAuthentication();
String username = authentication.getName();
Object principal = authentication.getPrincipal();
Collection<? extends GrantedAuthority> authorities = authentication.getAuthorities();
```

```
val context = SecurityContextHolder.getContext()
val authentication = context.authentication
val username = authentication.name
val principal = authentication.principal
val authorities = authentication.authorities
```

In Spring MVC, you can resolve the current principal with[](../integrations/mvc.html#mvc-authentication-principal)and the full `SecurityContext` with[](../integrations/mvc.html#mvc-current-security-context).For Servlet API access, use `HttpServletRequest#getRemoteUser`.

By default, `SecurityContextHolder` uses a `ThreadLocal` to store these details, which means that the `SecurityContext` is always available to methods in the same thread, even if the `SecurityContext` is not explicitly passed around as an argument to those methods.Using a `ThreadLocal` in this way is quite safe if you take care to clear the thread after the present principal’s request is processed.Spring Security’s [FilterChainProxy](../architecture.html#servlet-filterchainproxy) ensures that the `SecurityContext` is always cleared.

Some applications are not entirely suitable for using a `ThreadLocal`, because of the specific way they work with threads.For example, a Swing client might want all threads in a Java Virtual Machine to use the same security context.You can configure `SecurityContextHolder` with a strategy on startup to specify how you would like the context to be stored.For a standalone application, you would use the `SecurityContextHolder.MODE_GLOBAL` strategy.Other applications might want to have threads spawned by the secure thread also assume the same security identity.You can achieve this by using `SecurityContextHolder.MODE_INHERITABLETHREADLOCAL`.You can change the mode from the default `SecurityContextHolder.MODE_THREADLOCAL` in two ways.The first is to set a system property.The second is to call a static method on `SecurityContextHolder`.Most applications need not change from the default.However, if you do, take a look at the JavaDoc for `SecurityContextHolder` to learn more.

## SecurityContext

The [](../../api/java/org/springframework/security/core/context/SecurityContext.html) is obtained from the [SecurityContextHolder](#servlet-authentication-securitycontextholder).The `SecurityContext` contains an [Authentication](#servlet-authentication-authentication) object.

## Authentication

The [](../../api/java/org/springframework/security/core/Authentication.html) interface serves two main purposes within Spring Security:

- An input to 
- [](#servlet-authentication-authenticationmanager)
-  to provide the credentials a user has provided to
-  authenticate.
- When used in this scenario, 
- `isAuthenticated()`
-  returns 
- `false`
- .
- Represent the currently authenticated
-  user.
- You can obtain the current 
- `Authentication`
-  from the 
- [SecurityContext](#servlet-authentication-securitycontext)
- .

The `Authentication` contains:

- `principal`
- : Identifies the
-  user.
- When authenticating with a username/password this is often an instance of 
- [](passwords/user-details.html#servlet-authentication-userdetails)
- .
- `credentials`
- : Often a
-  password.
- In many cases, this is cleared after the user is authenticated, to ensure that it is not
-  leaked.
- `authorities`
- : The 
- [](#servlet-authentication-granted-authority)
-  instances are high-level permissions the user is
-  granted.
- Two examples are roles and
-  scopes.

It is also equipped with a `AdditionalRequiredFactorsBuilder` that allows you to mutate an existing `Authentication` instance and potentially merge it with another.This is useful in scenarios like taking the authorities from one authentication step, like form login, and applying them to another, like one-time-token login, like so:

- Java
- Kotlin

```
Authentication lastestResult = authenticationManager.authenticate(authenticationRequest);
Authentication previousResult = SecurityContextHolder.getContext().getAuthentication();
if (previousResult != null && previousResult.isAuthenticated()) {
	lastestResult = lastestResult.toBuilder()
			.authorities((a) -> a.addAll(previous.getAuthorities()))
			.build();
}
```

```
var latestResult: Authentication = authenticationManager.authenticate(authenticationRequest)
val previousResult = SecurityContextHolder.getContext().authentication;
if (previousResult?.isAuthenticated == true) {
    latestResult = latestResult.toBuilder().authorities { a ->
        a.addAll(previousResult.authorities)
    }.build()
}
```

## GrantedAuthority

[](../../api/java/org/springframework/security/core/GrantedAuthority.html) instances are high-level permissions that the user is granted.Two examples are roles and scopes.

You can obtain `GrantedAuthority` instances from the [](#servlet-authentication-authentication) method.This method provides a `Collection` of `GrantedAuthority` objects.A `GrantedAuthority` is, not surprisingly, an authority that is granted to the principal.Such authorities are usually “roles”, such as `ROLE_ADMINISTRATOR` or `ROLE_HR_SUPERVISOR`.These roles are later configured for web authorization, method authorization, and domain object authorization.Other parts of Spring Security interpret these authorities and expect them to be present.When using username/password based authentication `GrantedAuthority` instances are usually loaded by the [](passwords/user-details-service.html#servlet-authentication-userdetailsservice).

Usually, the `GrantedAuthority` objects are application-wide permissions.They are not specific to a given domain object.Thus, you would not likely have a `GrantedAuthority` to represent a permission to `Employee` object number 54, because if there are thousands of such authorities you would quickly run out of memory (or, at the very least, cause the application to take a long time to authenticate a user).Of course, Spring Security is expressly designed to handle this common requirement, but you should instead use the project’s domain object security capabilities for this purpose.

## AuthenticationManager

[](../../api/java/org/springframework/security/authentication/AuthenticationManager.html) is the API that defines how Spring Security’s Filters perform [authentication](../../features/authentication/index.html#authentication).The [](#servlet-authentication-authentication) that is returned is then set on the [SecurityContextHolder](#servlet-authentication-securitycontextholder) by the controller (that is, by [Spring Security’s  instances](../architecture.html#servlet-security-filters)) that invoked the `AuthenticationManager`.If you are not integrating with Spring Security’s `Filters` instances, you can set the `SecurityContextHolder` directly and are not required to use an `AuthenticationManager`.

While the implementation of `AuthenticationManager` could be anything, the most common implementation is [](#servlet-authentication-providermanager).

## ProviderManager

[](../../api/java/org/springframework/security/authentication/ProviderManager.html) is the most commonly used implementation of [](#servlet-authentication-authenticationmanager).`ProviderManager` delegates to a `List` of [](#servlet-authentication-authenticationprovider) instances.Each `AuthenticationProvider` has an opportunity to indicate that authentication should be successful, fail, or indicate it cannot make a decision and allow a downstream `AuthenticationProvider` to decide.If none of the configured `AuthenticationProvider` instances can authenticate, authentication fails with a `ProviderNotFoundException`, which is a special `AuthenticationException` that indicates that the `ProviderManager` was not configured to support the type of `Authentication` that was passed into it.

In practice each `AuthenticationProvider` knows how to perform a specific type of authentication.For example, one `AuthenticationProvider` might be able to validate a username/password, while another might be able to authenticate a SAML assertion.This lets each `AuthenticationProvider` do a very specific type of authentication while supporting multiple types of authentication and expose only a single `AuthenticationManager` bean.

`ProviderManager` also allows configuring an optional parent `AuthenticationManager`, which is consulted in the event that no `AuthenticationProvider` can perform authentication.The parent can be any type of `AuthenticationManager`, but it is often an instance of `ProviderManager`.

In fact, multiple `ProviderManager` instances might share the same parent `AuthenticationManager`.This is somewhat common in scenarios where there are multiple [](../architecture.html#servlet-securityfilterchain) instances that have some authentication in common (the shared parent `AuthenticationManager`), but also different authentication mechanisms (the different `ProviderManager` instances).

By default, `ProviderManager` tries to clear any sensitive credentials information from the `Authentication` object that is returned by a successful authentication request.This prevents information, such as passwords, being retained longer than necessary in the `HttpSession`.



|  | The `CredentialsContainer` interface plays a critical role in the authentication process.<br>It allows for the erasure of credential information once it is no longer needed, thereby enhancing security by ensuring sensitive data is not retained longer than necessary. |
| --- | --- |

This may cause issues when you use a cache of user objects, for example, to improve performance in a stateless application.If the `Authentication` contains a reference to an object in the cache (such as a `UserDetails` instance) and this has its credentials removed, it is no longer possible to authenticate against the cached value.You need to take this into account if you use a cache.An obvious solution is to first make a copy of the object, either in the cache implementation or in the `AuthenticationProvider` that creates the returned `Authentication` object.Alternatively, you can disable the `eraseCredentialsAfterAuthentication` property on `ProviderManager`.See the Javadoc for the [](../../api/java/org/springframework/security/authentication/ProviderManager.html) class.

## AuthenticationProvider

You can inject multiple [](../../api/java/org/springframework/security/authentication/AuthenticationProvider.html) instances into [](#servlet-authentication-providermanager).Each `AuthenticationProvider` performs a specific type of authentication.For example, [](passwords/dao-authentication-provider.html#servlet-authentication-daoauthenticationprovider) supports username/password-based authentication, while `JwtAuthenticationProvider` supports authenticating a JWT token.

## Request Credentials with `AuthenticationEntryPoint`

[](../../api/java/org/springframework/security/web/AuthenticationEntryPoint.html) is used to send an HTTP response that requests credentials from a client.

Sometimes, a client proactively includes credentials (such as a username and password) to request a resource.In these cases, Spring Security does not need to provide an HTTP response that requests credentials from the client, since they are already included.

In other cases, a client makes an unauthenticated request to a resource that they are not authorized to access.In this case, an implementation of `AuthenticationEntryPoint` is used to request credentials from the client.The `AuthenticationEntryPoint` implementation might perform a [redirect to a log in page](passwords/form.html#servlet-authentication-form), respond with an [WWW-Authenticate](passwords/basic.html#servlet-authentication-basic) header, or take other action.

## AbstractAuthenticationProcessingFilter

[](../../api/java/org/springframework/security/web/authentication/AbstractAuthenticationProcessingFilter.html) is used as a base `Filter` for authenticating a user’s credentials.Before the credentials can be authenticated, Spring Security typically requests the credentials by using [](#servlet-authentication-authenticationentrypoint).

Next, the `AbstractAuthenticationProcessingFilter` can authenticate any authentication requests that are submitted to it.

 When the user submits their credentials, the `AbstractAuthenticationProcessingFilter` creates an [](#servlet-authentication-authentication) from the `HttpServletRequest` to be authenticated.The type of `Authentication` created depends on the subclass of `AbstractAuthenticationProcessingFilter`.For example, [](passwords/form.html#servlet-authentication-usernamepasswordauthenticationfilter) creates a `UsernamePasswordAuthenticationToken` from a username and password that are submitted in the `HttpServletRequest`.

 Next, the [](#servlet-authentication-authentication) is passed into the [](#servlet-authentication-authenticationmanager) to be authenticated.

 If authentication fails, then Failure.

- The 
- [SecurityContextHolder](#servlet-authentication-securitycontextholder)
-  is cleared
-  out.
- `RememberMeServices.loginFail`
-  is
-  invoked.
- If remember me is not configured, this is a
-  no-op.
- See the 
- [rememberme](../../api/java/org/springframework/security/web/authentication/rememberme/package-summary.html)
-  package.
- `AuthenticationFailureHandler`
-  is
-  invoked.
- See the 
- [](../../api/java/org/springframework/security/web/authentication/AuthenticationFailureHandler.html)
-  interface.

 If authentication is successful, then Success.

- `SessionAuthenticationStrategy`
-  is notified of a new
-  login.
- See the 
- [](../../api/java/org/springframework/security/web/authentication/session/SessionAuthenticationStrategy.html)
-  interface.
- Any already-authenticated 
- `Authentication`
-  in the 
- [SecurityContextHolder](#servlet-authentication-securitycontextholder)
-  is loaded and
-  its
- authorities are added to the returned 
- [Authentication](#servlet-authentication-authentication)
- .
- The 
- [Authentication](#servlet-authentication-authentication)
-  is set on the 
- [SecurityContextHolder](#servlet-authentication-securitycontextholder)
- .
- Later, if you need to save the 
- `SecurityContext`
-  so that it can be automatically set on future requests, 
- `SecurityContextRepository#saveContext`
-  must be explicitly
-  invoked.
- See the 
- [](../../api/java/org/springframework/security/web/context/SecurityContextHolderFilter.html)
-  class.
- `RememberMeServices.loginSuccess`
-  is
-  invoked.
- If remember me is not configured, this is a
-  no-op.
- See the 
- [rememberme](../../api/java/org/springframework/security/web/authentication/rememberme/package-summary.html)
-  package.
- `ApplicationEventPublisher`
-  publishes an 
- `InteractiveAuthenticationSuccessEvent`
- .
- `AuthenticationSuccessHandler`
-  is
-  invoked.
- See the 
- [](../../api/java/org/springframework/security/web/authentication/AuthenticationSuccessHandler.html)
-  interface.
- [Spring Security](../../index.html)

Stable

- [7.1.2](architecture.html)
- [7.0.8](../../7.0/servlet/authentication/architecture.html)
- [6.5.11](../../6.5/servlet/authentication/architecture.html)

Preview

- [7.2.0-RC1](../../7.2/servlet/authentication/architecture.html)

Snapshot

- [7.2.0-SNAPSHOT](../../7.2-SNAPSHOT/servlet/authentication/architecture.html)
- [7.1.3-SNAPSHOT](../../7.1-SNAPSHOT/servlet/authentication/architecture.html)
- [7.0.9-SNAPSHOT](../../7.0-SNAPSHOT/servlet/authentication/architecture.html)
- [6.5.12-SNAPSHOT](../../6.5-SNAPSHOT/servlet/authentication/architecture.html)
- Related Spring
-  Documentation

Copyright © 2005 -  Broadcom. All Rights Reserved. The term "Broadcom" refers to Broadcom Inc. and/or its subsidiaries.

[Terms of Use](https://www.vmware.com/help/legal.html) • [Privacy](https://www.vmware.com/help/privacy.html) • [Trademark Guidelines](https://spring.io/trademarks)• [Thank you](https://spring.io/thank-you) • [Your California Privacy Rights](https://www.vmware.com/help/privacy/california-privacy-rights.html) • Cookie Settings

Apache®, Apache Tomcat®, Apache Kafka®, Apache Cassandra™, and Apache Geode™ are trademarks or registered trademarks of the Apache Software Foundation in the United States and/or other countries. Java™, Java™ SE, Java™ EE, and OpenJDK™ are trademarks of Oracle and/or its affiliates. Kubernetes® is a registered trademark of the Linux Foundation in the United States and other countries. Linux® is the registered trademark of Linus Torvalds in the United States and other countries. Windows® and Microsoft® Azure are registered trademarks of Microsoft Corporation. “AWS” and “Amazon Web Services” are trademarks or registered trademarks of Amazon.com Inc. or its affiliates. All other trademarks and copyrights are property of their respective owners and are only mentioned for informative purposes. Other names may be trademarks of their respective owners.

[Youtube](https://www.youtube.com/user/SpringSourceDev)[GitHub](https://github.com/spring-projects)[Twitter](https://twitter.com/springcentral)

[Search in all Spring Docs](../../search.html)

[](https://www.algolia.com/)