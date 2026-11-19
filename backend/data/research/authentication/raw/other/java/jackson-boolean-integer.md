**Jackson and JSON in Java**, finally learn with a


## 1\. Introduction

The [Jackson Library](https://www.baeldung.com/jackson-object-mapper-tutorial) is a de facto standard in the Java world when it comes to processing JSON. Despite Jackson’s well-defined defaults, for mapping a _Boolean_ value to _Integer_, we still need to do manual configurations.

Certainly, some developers wonder how to achieve this in the best way and with minimum effort.

In this article, we’ll explain how to serialize _Boolean_ values as _Integer_ s — plus, numeric strings — and vice versa in Jackson.

## 2\. Serialization

Initially, we’ll look into the serialization part. To test _Boolean_ to _Integer_ serialization, let’s define our model, _Game_:

```java
public class Game {

    private Long id;
    private String name;
    private Boolean paused;
    private Boolean over;

    // constructors, getters and setters
}Copy
```

As usual, the default serialization of the _Game_ object will use Jackson’s _ObjectMapper_:

```java
ObjectMapper mapper = new ObjectMapper();
Game game = new Game(1L, "My Game");
game.setPaused(true);
game.setOver(false);
String json = mapper.writeValueAsString(game);Copy
```

Not surprisingly, the output for _Boolean_ fields will be the default — _true_ or _false_:

```java
{"id":1, "name":"My Game", "paused":true, "over":false}Copy
```

However, we aim to get the following JSON output from our _Game_ object in the end:

```java
{"id":1, "name":"My Game", "paused":1, "over":0}Copy
```

### 2.1. Field Level Configuration

One pretty straightforward way of serializing into _Integer_ is annotating our _Boolean_ fields with _@JsonFormat_ and setting the _Shape.NUMBER_ for it:

```java
@JsonFormat(shape = Shape.NUMBER)
private Boolean paused;

@JsonFormat(shape = Shape.NUMBER)
private Boolean over;Copy
```

Then, let’s try our serialization in a test method:

```java
ObjectMapper mapper = new ObjectMapper();
Game game = new Game(1L, "My Game");
game.setPaused(true);
game.setOver(false);
String json = mapper.writeValueAsString(game);

assertThat(json)
  .isEqualTo("{\"id\":1,\"name\":\"My Game\",\"paused\":1,\"over\":0}");Copy
```

As we notice in our JSON output, our _Boolean_ fields — _paused_ and _over_ — formed into numbers _1_ and _0_. We can see that the values are in integer format since they aren’t surrounded by quotes.

### 2.2. Global Configuration

Sometimes, annotating every field isn’t practical. For example, depending on requirements, we may need to configure our _Boolean_ to _Integer_ serialization globally.

Luckily, **Jackson allows us to globally configure _@JsonFormat_ by overriding the defaults in _ObjectMapper_**:

```java
ObjectMapper mapper = new ObjectMapper();
mapper.configOverride(Boolean.class)
  .setFormat(JsonFormat.Value.forShape(Shape.NUMBER));

Game game = new Game(1L, "My Game");
game.setPaused(true);
game.setOver(false);
String json = mapper.writeValueAsString(game);

assertThat(json)
  .isEqualTo("{\"id\":1,\"name\":\"My Game\",\"paused\":1,\"over\":0}");Copy
```

## 3\. Deserialization

Similarly, we may also want to obtain _Boolean_ values from numbers while deserializing JSON strings into our models.

Fortunately, Jackson can parse numbers — only _1_ and _0_ — into _Boolean_ values by default. So, we don’t need to use _@JsonFormat_ annotation or any additional configuration either.

Thus, with no configuration, let’s see this behavior with the help of another test method:

```java
ObjectMapper mapper = new ObjectMapper();
String json = "{\"id\":1,\"name\":\"My Game\",\"paused\":1,\"over\":0}";
Game game = mapper.readValue(json, Game.class);

assertThat(game.isPaused()).isEqualTo(true);
assertThat(game.isOver()).isEqualTo(false);Copy
```

Consequently, **_Integer_ to _Boolean_ deserialization is supported out of the box in Jackson**.

## 4\. Numeric Strings Instead of Integers

Another use case is using numeric strings — _“1”_ and _“0”_ — instead of integers. In this case, serializing _Boolean_ values into numeric strings or deserializing them back to _Boolean_ needs some more effort.

### 4.1. Serializing Into Numeric Strings

To serialize a _Boolean_ value into numeric string equivalents, we need to define a custom serializer.

So, let’s create our _NumericBooleanSerializer_ by extending Jackson’s _JsonSerializer_:

```java
public class NumericBooleanSerializer extends JsonSerializer<Boolean> {

    @Override
    public void serialize(Boolean value, JsonGenerator gen, SerializerProvider serializers)
      throws IOException {
        gen.writeString(value ? "1" : "0");
    }
}Copy
```

As a side note, normally, _Boolean_ types can be _null_. However, Jackson handles this internally and doesn’t take our custom serializer into account when the _value_ field is _null_. Therefore, we’re safe here.

Next, we’ll register our custom serializer so that Jackson recognizes and uses it.

**If we need this behavior only for a limited number of fields, we can choose the field level configuration with the _@JsonSerialize_ annotation.**

Accordingly, let’s annotate our _Boolean_ fields, _paused_ and _over_:

```java
@JsonSerialize(using = NumericBooleanSerializer.class)
private Boolean paused;

@JsonSerialize(using = NumericBooleanSerializer.class)
private Boolean over;Copy
```

Then, likewise, we try the serialization in a test method:

```java
ObjectMapper mapper = new ObjectMapper();
Game game = new Game(1L, "My Game");
game.setPaused(true);
game.setOver(false);
String json = mapper.writeValueAsString(game);

assertThat(json)
  .isEqualTo("{\"id\":1,\"name\":\"My Game\",\"paused\":\"1\",\"over\":\"0\"}");Copy
```

Although the test method implementation is almost identical to the previous ones, we should pay attention to the quotes — _“paused”:”1″, “over”:”0″_ — around the number values. Surely, this indicates those values are actual strings containing numeric contents.

Last but not least, in case we need to perform this custom serialization everywhere, **Jackson supports global configuration of serializers by adding them to _ObjectMapper_ via Jackson Modules**:

```java
ObjectMapper mapper = new ObjectMapper();
SimpleModule module = new SimpleModule();
module.addSerializer(Boolean.class, new NumericBooleanSerializer());
mapper.registerModule(module);

Game game = new Game(1L, "My Game");
game.setPaused(true);
game.setOver(false);
String json = mapper.writeValueAsString(game);

assertThat(json)
  .isEqualTo("{\"id\":1,\"name\":\"My Game\",\"paused\":\"1\",\"over\":\"0\"}");Copy
```

As a result, Jackson serializes all _Boolean_ typed fields as numeric strings as long as we use the same _ObjectMapper_ instance.

### 4.2. Deserializing From Numeric Strings

Similar to serializing, this time we’ll define a custom deserializer to parse numeric strings into _Boolean_ values.

Let’s create our class _NumericBooleanDeserializer_ by extending _JsonDeserializer_:

```java
public class NumericBooleanDeserializer extends JsonDeserializer<Boolean> {

    @Override
    public Boolean deserialize(JsonParser p, DeserializationContext ctxt)
      throws IOException {
        if ("1".equals(p.getText())) {
            return Boolean.TRUE;
        }
        if ("0".equals(p.getText())) {
            return Boolean.FALSE;
        }
        return null;
    }

}Copy
```

Next, we annotate our _Boolean_ fields once more, but this time with _@JsonDeserialize_:

```java
@JsonSerialize(using = NumericBooleanSerializer.class)
@JsonDeserialize(using = NumericBooleanDeserializer.class)
private Boolean paused;

@JsonSerialize(using = NumericBooleanSerializer.class)
@JsonDeserialize(using = NumericBooleanDeserializer.class)
private Boolean over;Copy
```

So, let’s write another test method to see our _NumericBooleanDeserializer_ in action:

```java
ObjectMapper mapper = new ObjectMapper();
String json = "{\"id\":1,\"name\":\"My Game\",\"paused\":\"1\",\"over\":\"0\"}";
Game game = mapper.readValue(json, Game.class);

assertThat(game.isPaused()).isEqualTo(true);
assertThat(game.isOver()).isEqualTo(false);Copy
```

Alternatively, a global configuration of our custom deserializer is also possible via Jackson Modules:

```java
ObjectMapper mapper = new ObjectMapper();
SimpleModule module = new SimpleModule();
module.addDeserializer(Boolean.class, new NumericBooleanDeserializer());
mapper.registerModule(module);

String json = "{\"id\":1,\"name\":\"My Game\",\"paused\":\"1\",\"over\":\"0\"}";
Game game = mapper.readValue(json, Game.class);

assertThat(game.isPaused()).isEqualTo(true);
assertThat(game.isOver()).isEqualTo(false);Copy
```
