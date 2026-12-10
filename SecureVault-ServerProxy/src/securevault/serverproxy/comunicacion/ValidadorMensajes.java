package securevault.serverproxy.comunicacion;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonPrimitive;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public final class ValidadorMensajes {

    private static final int PROFUNDIDAD_MAXIMA = 16;

    private ValidadorMensajes() {
    }

    public static MensajeCifrado interpretarMensajeCifrado(String contenido) {
        JsonObject objeto = obtenerObjetoJson(contenido);

        return new MensajeCifrado(
                obtenerCadenaObligatoria(objeto, "llaveCifrada"),
                obtenerCadenaObligatoria(objeto, "iv"),
                obtenerCadenaObligatoria(objeto, "datosCifrados"));
    }

    public static MensajeAutenticado interpretarMensajeAutenticado(
            String contenido) {

        JsonObject objeto = obtenerObjetoJson(contenido);
        String accessKeyId =obtenerCadenaObligatoria(objeto, "accessKeyId");
        long fechaGeneracion = obtenerFechaGeneracion(objeto);
        String identificadorMensaje =
                obtenerCadenaObligatoria(objeto, "identificadorMensaje");
        String contenidoMensaje = obtenerCadenaObligatoria(objeto, "contenido");
        String hmac = obtenerCadenaObligatoria(objeto, "hmac");

        return new MensajeAutenticado(
                accessKeyId,
                fechaGeneracion,
                identificadorMensaje,
                contenidoMensaje,
                hmac);
    }

    public static Solicitud interpretarSolicitud(String contenido) {

        JsonObject objeto = obtenerObjetoJson(contenido);
        String idSolicitud = obtenerCadenaObligatoria(objeto, "idSolicitud");
        String nombreOperacion = obtenerCadenaObligatoria(objeto, "operacion");

        Operacion operacion;

        try {
            operacion = Operacion.valueOf(nombreOperacion);
        } catch (IllegalArgumentException ex) {
            throw new JsonParseException(
                    "La operación solicitada es desconocida.", ex);
        }

        String token = obtenerCadenaOpcional(objeto, "token");
        JsonObject datos = obtenerObjetoOpcional(objeto, "datos");

        return new Solicitud(
                idSolicitud,
                operacion,
                token,
                datos);
    }

    public static Respuesta interpretarRespuesta(String contenido) {
        JsonObject objeto = obtenerObjetoJson(contenido);

        String idSolicitud = obtenerCadenaObligatoria(objeto, "idSolicitud");
        boolean exito = obtenerBooleano(objeto, "exito");
        String codigo = obtenerCadenaObligatoria(objeto, "codigo");
        String mensaje = obtenerCadenaObligatoria(objeto, "mensaje");
        JsonObject datos = obtenerObjetoOpcional(objeto, "datos");

        return new Respuesta(
                idSolicitud,
                exito,
                codigo,
                mensaje,
                datos);
    }

    public static JsonObject obtenerObjetoJson(String contenido) {

        if (contenido == null || contenido.isEmpty()) {
            throw new JsonParseException(
                    "El contenido JSON es obligatorio.");
        }

        try (JsonReader lector = new JsonReader(new StringReader(contenido))) {
            lector.setLenient(false);
            JsonElement elemento = leerElemento(lector, 0);

            if (!elemento.isJsonObject()) {
                throw new JsonParseException(
                        "El contenido debe ser un objeto JSON.");
            }

            if (lector.peek() != JsonToken.END_DOCUMENT) {
                throw new JsonParseException(
                        "El contenido JSON contiene datos adicionales.");
            }

            return elemento.getAsJsonObject();

        } catch (IOException | IllegalStateException
                | NumberFormatException ex) {
            throw new JsonParseException(
                    "El contenido JSON es inválido.", ex);
        }
    }

    private static JsonElement leerElemento(JsonReader lector, int profundidad)
            throws IOException {
        switch (lector.peek()) {
            case BEGIN_OBJECT:
                validarProfundidad(profundidad);
                return leerObjeto(lector, profundidad + 1);
            case BEGIN_ARRAY:
                validarProfundidad(profundidad);
                return leerArreglo(lector, profundidad + 1);
            case STRING:
                String cadena = lector.nextString();
                validarUnicode(cadena);
                return new JsonPrimitive(cadena);
            case NUMBER:
                return new JsonPrimitive(new BigDecimal(lector.nextString()));
            case BOOLEAN:
                return new JsonPrimitive(lector.nextBoolean());
            case NULL:
                lector.nextNull();
                return JsonNull.INSTANCE;
            default:
                throw new JsonParseException(
                        "Se encontró un elemento JSON inválido.");
        }
    }

    private static JsonObject leerObjeto(JsonReader lector, int profundidad)
            throws IOException {

        JsonObject objeto = new JsonObject();
        lector.beginObject();

        while (lector.hasNext()) {
            String nombre = lector.nextName();
            validarUnicode(nombre);

            if (objeto.has(nombre)) {
                throw new JsonParseException(
                        "El objeto JSON contiene atributos duplicados.");
            }

            objeto.add(nombre, leerElemento(lector, profundidad));
        }

        lector.endObject();

        return objeto;
    }

    private static JsonArray leerArreglo(JsonReader lector, int profundidad)
            throws IOException {

        JsonArray arreglo = new JsonArray();
        lector.beginArray();

        while (lector.hasNext()) {
            arreglo.add(leerElemento(lector, profundidad));
        }

        lector.endArray();

        return arreglo;
    }

    private static void validarProfundidad(int profundidad) {
        if (profundidad >= PROFUNDIDAD_MAXIMA) {
            throw new JsonParseException(
                    "Se excedió la profundidad máxima del contenido JSON.");
        }
    }

    private static void validarUnicode(String contenido) {
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(contenido)) {
            throw new JsonParseException(
                    "El contenido contiene caracteres Unicode inválidos.");
        }
    }

    public static String obtenerCadena(JsonObject objeto, String nombre) {
        JsonElement elemento = objeto.get(nombre);
        return elemento != null
                && elemento.isJsonPrimitive()
                && elemento.getAsJsonPrimitive().isString()
                    ? elemento.getAsString() : null;
    }

    private static String obtenerCadenaObligatoria(
            JsonObject objeto, String nombre) {
        String cadena = obtenerCadena(objeto, nombre);
        if (cadena == null || cadena.isEmpty()) {
            throw new JsonParseException(
                    "Un campo de texto obligatorio es inválido.");
        }
        return cadena;
    }

    private static JsonElement obtenerElementoPresente(
            JsonObject objeto, String nombre) {
        JsonElement elemento = objeto.get(nombre);
        if (elemento == null) {
            throw new JsonParseException("Un campo obligatorio está ausente.");
        }
        return elemento;
    }

    private static String obtenerCadenaOpcional(JsonObject objeto, String nombre) {
        JsonElement elemento = obtenerElementoPresente(objeto, nombre);
        return elemento.isJsonNull()
                ? null : obtenerCadenaObligatoria(objeto, nombre);
    }

    private static JsonObject obtenerObjetoOpcional(
            JsonObject objeto, String nombre) {
        JsonElement elemento = obtenerElementoPresente(objeto, nombre);
        if (elemento.isJsonNull()) {
            return null;
        }
        if (!elemento.isJsonObject()) {
            throw new JsonParseException(
                    "Un campo no contiene un objeto JSON válido.");
        }
        return elemento.getAsJsonObject();
    }

    private static boolean obtenerBooleano(
            JsonObject objeto, String nombre) {

        JsonElement elemento = objeto.get(nombre);

        if (elemento == null
                || !elemento.isJsonPrimitive()
                || !elemento.getAsJsonPrimitive().isBoolean()) {
            throw new JsonParseException(
                    "Un campo booleano obligatorio es inválido.");
        }

        return elemento.getAsBoolean();
    }

    public static Long obtenerEnteroLargo(JsonObject objeto, String nombre) {
        JsonElement elemento = objeto.get(nombre);

        if (elemento == null
                || !elemento.isJsonPrimitive()
                || !elemento.getAsJsonPrimitive().isNumber()) {
            return null;
        }
        try {
            return elemento.getAsBigDecimal().longValueExact();
        } catch (NumberFormatException | ArithmeticException ex) {
            return null;
        }
    }

    private static long obtenerFechaGeneracion(JsonObject objeto) {
        Long fecha = obtenerEnteroLargo(objeto, "fechaGeneracion");

        if (fecha == null || fecha <= 0) {
            throw new JsonParseException(
                    "La fecha de generación debe ser un entero positivo.");
        }
        return fecha;
    }

    public static Integer obtenerIdentificador(JsonObject objeto, String nombre) {
        Long identificador = obtenerEnteroLargo(objeto, nombre);

        if (identificador == null
                || identificador <= 0
                || identificador > Integer.MAX_VALUE) {
            return null;
        }
        return identificador.intValue();
    }

    public static byte[] obtenerBytesBase64(
            JsonObject objeto, String nombre, int maximoBytes) {
        String contenido = obtenerCadena(objeto, nombre);

        if (contenido == null
                || contenido.isEmpty()
                || contenido.length() > 4L * ((maximoBytes + 2L) / 3L)) {
            return null;
        }
        try {
            byte[] bytes = Base64.getDecoder().decode(contenido);
            return bytes.length == 0
                    || bytes.length > maximoBytes? null : bytes;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }
}
