package securevault.cliente.servicios.red;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.seguridad.CifradoHibridoUtil;
import securevault.cliente.seguridad.ConfiguracionCliente;

public final class ClienteSocket {
    private static final int LIMITE_TRAMA_BYTES = 50 * 1024 * 1024;
    private static final int TIMEOUT_CONEXION_MS = 10000;
    private static final int TIMEOUT_LECTURA_MS = 30000;
    private static final int PLAZO_MAXIMO_TRAMA_MS = 60000;
    private final Gson gson = new GsonBuilder().serializeNulls().create();

    public Respuesta enviarSolicitud(Solicitud solicitud) throws ErrorConexionException {
        validarSolicitud(solicitud);
        byte[] llaveAes = null;
        byte[] bytesSolicitud = null;
        byte[] bytesRespuesta = null;
        try {
            String host = ConfiguracionCliente.obtenerHostProxy();
            int puerto = ConfiguracionCliente.obtenerPuertoProxy();
            byte[] clavePublicaProxy = ConfiguracionCliente.obtenerBytesClavePublicaProxy();
            bytesSolicitud = gson.toJson(solicitud).getBytes(StandardCharsets.UTF_8);
            llaveAes = CifradoHibridoUtil.generarLlaveAes();
            MensajeCifrado peticionCifrada = CifradoHibridoUtil.cifrarSolicitud(
                    bytesSolicitud, llaveAes, clavePublicaProxy);
            String tramaSalida = gson.toJson(peticionCifrada);
            String tramaEntrada = intercambiarTrama(host, puerto, tramaSalida);
            MensajeCifrado respuestaCifrada = interpretarMensajeCifrado(tramaEntrada);
            bytesRespuesta = CifradoHibridoUtil.descifrarRespuesta(
                    respuestaCifrada, llaveAes, peticionCifrada.getIv());
            String contenidoRespuesta = StandardCharsets.UTF_8.newDecoder()
                    .decode(ByteBuffer.wrap(bytesRespuesta)).toString();
            Respuesta respuesta = interpretarRespuesta(contenidoRespuesta);
            if (!solicitud.getIdSolicitud().equals(respuesta.getIdSolicitud())) {
                throw new ErrorConexionException("El identificador de la respuesta no coincide con la solicitud.");
            }
            return respuesta;
        } catch (IOException | GeneralSecurityException | JsonParseException | IllegalArgumentException ex) {
            throw new ErrorConexionException("No fue posible completar la comunicación segura con el proxy.", ex);
        } finally {
            if (llaveAes != null) {
                Arrays.fill(llaveAes, (byte) 0);
            }
            if (bytesSolicitud != null) {
                Arrays.fill(bytesSolicitud, (byte) 0);
            }
            if (bytesRespuesta != null) {
                Arrays.fill(bytesRespuesta, (byte) 0);
            }
        }
    }

    private String intercambiarTrama(String host, int puerto, String tramaSalida) throws IOException {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, puerto), TIMEOUT_CONEXION_MS);
            socket.setSoTimeout(TIMEOUT_LECTURA_MS);
            DataOutputStream salida = new DataOutputStream(socket.getOutputStream());
            ComunicacionTramas.enviarTrama(salida, tramaSalida, LIMITE_TRAMA_BYTES);
            return ComunicacionTramas.recibirTrama(socket, LIMITE_TRAMA_BYTES,
                    TIMEOUT_LECTURA_MS, PLAZO_MAXIMO_TRAMA_MS);
        }
    }

    private void validarSolicitud(Solicitud solicitud) {
        if (solicitud == null) {
            throw new IllegalArgumentException("La solicitud es obligatoria.");
        }
        if (solicitud.getIdSolicitud() == null || solicitud.getIdSolicitud().isEmpty()) {
            throw new IllegalArgumentException("El identificador de la solicitud es obligatorio.");
        }
        if (solicitud.getOperacion() == null) {
            throw new IllegalArgumentException("La operación es obligatoria.");
        }
    }

    private MensajeCifrado interpretarMensajeCifrado(String contenido) {
        JsonObject objeto = obtenerObjetoJson(contenido);
        if (!esCadenaValida(objeto.get("iv")) || !esCadenaValida(objeto.get("datosCifrados"))) {
            throw new JsonParseException("La respuesta cifrada está incompleta.");
        }
        if (objeto.has("llaveCifrada") && !objeto.get("llaveCifrada").isJsonNull()) {
            throw new JsonParseException("La respuesta contiene una llave inesperada.");
        }
        return gson.fromJson(objeto, MensajeCifrado.class);
    }

    private Respuesta interpretarRespuesta(String contenido) {
        JsonObject objeto = obtenerObjetoJson(contenido);
        JsonElement exito = objeto.get("exito");
        JsonElement datos = objeto.get("datos");

        if (!esCadenaValida(objeto.get("idSolicitud"))
                || !esCadenaValida(objeto.get("codigo"))
                || !esCadenaValida(objeto.get("mensaje"))) {
            throw new JsonParseException("La respuesta está incompleta.");
        }
        if (exito == null
                || !exito.isJsonPrimitive()
                || !exito.getAsJsonPrimitive().isBoolean()) {
            throw new JsonParseException("El estado de la respuesta es inválido.");
        }
        if (datos == null || (!datos.isJsonNull() && !datos.isJsonObject())) {
            throw new JsonParseException("Los datos de la respuesta son inválidos.");
        }

        JsonObject datosObjeto = datos.isJsonNull()
                ? null
                : datos.getAsJsonObject();

        return new Respuesta(
                objeto.get("idSolicitud").getAsString(),
                exito.getAsBoolean(),
                objeto.get("codigo").getAsString(),
                objeto.get("mensaje").getAsString(),
                datosObjeto
        );
    }

    private JsonObject obtenerObjetoJson(String contenido) {
        JsonElement elemento = JsonParser.parseString(contenido);
        if (!elemento.isJsonObject()) {
            throw new JsonParseException("Se esperaba un objeto JSON.");
        }
        return elemento.getAsJsonObject();
    }

    private boolean esCadenaValida(JsonElement elemento) {
        return elemento != null && elemento.isJsonPrimitive()
                && elemento.getAsJsonPrimitive().isString() && !elemento.getAsString().isEmpty();
    }
}
