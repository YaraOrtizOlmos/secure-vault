package securevault.cliente.servicios.red;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.util.Base64;
import java.util.UUID;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;

/** Frontera común para las respuestas de los servicios de órdenes y auditoría. */
final class ProtocoloServicio {
    interface Transporte {
        Respuesta enviar(Solicitud solicitud) throws ErrorConexionException;
    }

    private final Transporte transporte;

    ProtocoloServicio(Transporte transporte) {
        this.transporte = transporte;
    }

    JsonObject solicitar(Operacion operacion, String token, JsonObject datos,
            String codigoEsperado) throws ErrorConexionException, ErrorServicioException {
        Respuesta respuesta = transporte.enviar(new Solicitud(
                UUID.randomUUID().toString(), operacion, token, datos));
        if (!respuesta.isExito()) {
            throw new ErrorServicioException(respuesta.getCodigo(), respuesta.getMensaje());
        }
        if (!codigoEsperado.equals(respuesta.getCodigo())) {
            throw invalida();
        }
        return respuesta.getDatos();
    }

    static JsonElement campo(JsonObject datos, String nombre) throws ErrorConexionException {
        if (datos == null || !datos.has(nombre)) {
            throw invalida();
        }
        return datos.get(nombre);
    }

    static String texto(JsonObject datos, String nombre, boolean nullable)
            throws ErrorConexionException {
        JsonElement valor = campo(datos, nombre);
        if (nullable && valor.isJsonNull()) {
            return null;
        }
        if (!valor.isJsonPrimitive() || !valor.getAsJsonPrimitive().isString()) {
            throw invalida();
        }
        return valor.getAsString();
    }

    static long numero(JsonObject datos, String nombre, boolean nullable)
            throws ErrorConexionException {
        JsonElement valor = campo(datos, nombre);
        if (nullable && valor.isJsonNull()) {
            return 0;
        }
        if (!valor.isJsonPrimitive() || !valor.getAsJsonPrimitive().isNumber()) {
            throw invalida();
        }
        try {
            long numero = valor.getAsBigDecimal().longValueExact();
            if (numero <= 0) {
                throw invalida();
            }
            return numero;
        } catch (ArithmeticException | NumberFormatException ex) {
            throw new ErrorConexionException("Identificador o fecha inválidos.", ex);
        }
    }

    static int id(JsonObject datos, String nombre, boolean nullable)
            throws ErrorConexionException {
        long valor = numero(datos, nombre, nullable);
        if (valor > Integer.MAX_VALUE) {
            throw invalida();
        }
        return (int) valor;
    }

    static JsonObject objeto(JsonElement valor) throws ErrorConexionException {
        if (valor == null || !valor.isJsonObject()) {
            throw invalida();
        }
        return valor.getAsJsonObject();
    }

    static JsonArray arreglo(JsonObject datos, String nombre) throws ErrorConexionException {
        JsonElement valor = campo(datos, nombre);
        if (!valor.isJsonArray()) {
            throw invalida();
        }
        return valor.getAsJsonArray();
    }

    static boolean booleano(JsonObject datos, String nombre) throws ErrorConexionException {
        JsonElement valor = campo(datos, nombre);
        if (!valor.isJsonPrimitive() || !valor.getAsJsonPrimitive().isBoolean()) {
            throw invalida();
        }
        return valor.getAsBoolean();
    }

    static byte[] bytes(JsonObject datos, String nombre, boolean nullable)
            throws ErrorConexionException {
        String valor = texto(datos, nombre, nullable);
        if (valor == null) {
            return null;
        }
        try {
            return Base64.getDecoder().decode(valor);
        } catch (IllegalArgumentException ex) {
            throw new ErrorConexionException("Datos binarios inválidos del servidor.", ex);
        }
    }

    static ErrorConexionException invalida() {
        return new ErrorConexionException("El servidor devolvió datos incompletos o inválidos.");
    }
}
