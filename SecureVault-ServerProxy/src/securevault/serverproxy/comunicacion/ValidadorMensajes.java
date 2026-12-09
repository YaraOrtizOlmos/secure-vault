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

public final class ValidadorMensajes {

    private static final int PROFUNDIDAD_MAXIMA = 16;

    private ValidadorMensajes() {
    }

    public static MensajeCifrado interpretarMensajeCifrado(
            String contenido) {

        JsonObject objeto = obtenerObjetoJson(contenido);

        return new MensajeCifrado(
                obtenerCadenaObligatoria(objeto, "llaveCifrada"),
                obtenerCadenaObligatoria(objeto, "iv"),
                obtenerCadenaObligatoria(objeto, "datosCifrados"));
    }

    public static MensajeAutenticado interpretarMensajeAutenticado(
            String contenido) {

        JsonObject objeto = obtenerObjetoJson(contenido);

        String accessKeyId =
                obtenerCadenaObligatoria(objeto, "accessKeyId");

        long fechaGeneracion = obtenerFechaGeneracion(objeto);

        String identificadorMensaje =
                obtenerCadenaObligatoria(objeto, "identificadorMensaje");

        String contenidoMensaje =
                obtenerCadenaObligatoria(objeto, "contenido");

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

        String idSolicitud =
                obtenerCadenaObligatoria(objeto, "idSolicitud");

        String nombreOperacion =
                obtenerCadenaObligatoria(objeto, "operacion");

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

        String idSolicitud =
                obtenerCadenaObligatoria(objeto, "idSolicitud");

        boolean exito = obtenerBooleano(objeto, "exito");

        String codigo =
                obtenerCadenaObligatoria(objeto, "codigo");

        String mensaje =
                obtenerCadenaObligatoria(objeto, "mensaje");

        JsonObject datos = obtenerObjetoOpcional(objeto, "datos");

        return new Respuesta(
                idSolicitud,
                exito,
                codigo,
                mensaje,
                datos);
    }

    private static JsonObject obtenerObjetoJson(String contenido) {

        if (contenido == null || contenido.isEmpty()) {

            throw new JsonParseException(
                    "El contenido JSON es obligatorio.");
        }

        try (JsonReader lector =
                new JsonReader(new StringReader(contenido))) {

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

    private static JsonElement leerElemento(
            JsonReader lector, int profundidad)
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

                return new JsonPrimitive(
                        new BigDecimal(lector.nextString()));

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

    private static JsonObject leerObjeto(
            JsonReader lector, int profundidad)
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

            objeto.add(
                    nombre,
                    leerElemento(lector, profundidad));
        }

        lector.endObject();

        return objeto;
    }

    private static JsonArray leerArreglo(
            JsonReader lector, int profundidad)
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

    private static String obtenerCadenaObligatoria(
            JsonObject objeto, String nombre) {

        JsonElement elemento = objeto.get(nombre);

        if (!esCadenaValida(elemento)) {

            throw new JsonParseException(
                    "Un campo de texto obligatorio es inválido.");
        }

        return elemento.getAsString();
    }

    private static String obtenerCadenaOpcional(
            JsonObject objeto, String nombre) {

        JsonElement elemento = objeto.get(nombre);

        if (elemento == null) {

            throw new JsonParseException(
                    "Un campo obligatorio está ausente.");
        }

        if (elemento.isJsonNull()) {
            return null;
        }

        if (!esCadenaValida(elemento)) {

            throw new JsonParseException(
                    "Un campo de texto opcional es inválido.");
        }

        return elemento.getAsString();
    }

    private static JsonObject obtenerObjetoOpcional(
            JsonObject objeto, String nombre) {

        JsonElement elemento = objeto.get(nombre);

        if (elemento == null) {

            throw new JsonParseException(
                    "Un campo obligatorio está ausente.");
        }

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

    private static long obtenerFechaGeneracion(JsonObject objeto) {

        JsonElement fecha = objeto.get("fechaGeneracion");

        if (fecha == null
                || !fecha.isJsonPrimitive()
                || !fecha.getAsJsonPrimitive().isNumber()) {

            throw new JsonParseException(
                    "La fecha de generación es inválida.");
        }

        long fechaGeneracion;

        try {

            fechaGeneracion =
                    fecha.getAsBigDecimal().longValueExact();

        } catch (NumberFormatException | ArithmeticException ex) {

            throw new JsonParseException(
                    "La fecha de generación debe ser un número entero.",
                    ex);
        }

        if (fechaGeneracion <= 0) {

            throw new JsonParseException(
                    "La fecha de generación debe ser positiva.");
        }

        return fechaGeneracion;
    }

    private static boolean esCadenaValida(JsonElement elemento) {

        return elemento != null
                && elemento.isJsonPrimitive()
                && elemento.getAsJsonPrimitive().isString()
                && !elemento.getAsString().isEmpty();
    }
}