# Populated security context is the current user

Source: Spring Security, servlet authentication architecture
Original URL: https://docs.spring.io/spring-security/reference/servlet/authentication/architecture.html
Raw file: raw/other/java/java_architecture_authentication.md

## Rule

Spring Security does not care how `SecurityContextHolder` was filled. If it contains an `Authentication`, that value is the current user.

```java
SecurityContext context = SecurityContextHolder.createEmptyContext();
Authentication authentication =
    new TestingAuthenticationToken("username", "password", "ROLE_USER");
context.setAuthentication(authentication);
SecurityContextHolder.setContext(context);
```

## Same shape

Any filter, header, or helper that writes an `Authentication` into the context before the authorization check. The check sees a user. It does not see whether a password was compared.
