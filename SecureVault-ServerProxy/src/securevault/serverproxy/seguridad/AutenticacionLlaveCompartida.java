package securevault.serverproxy.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.serverproxy.comunicacion.MensajeAutenticado;

public final class AutenticacionLlaveCompartida {

    public static final String PROXY_SERVIDOR = "PROXY_SERVIDOR";
    public static final String SERVIDOR_PROXY = "SERVIDOR_PROXY";

    private static final String ALGORITMO = "HmacSHA256";
    private static final String VARIABLE_ENTORNO_PSK = "SECUREVAULT_PSK";
    private static final String ACCESS_KEY_ID_AUTORIZADO = "PROXY_SECUREVAULT_01";

    private static final int TAMANO_LLAVE = 32;
    private static final int TAMANO_HMAC = 32;
    private static final int TAMANO_IDENTIFICADOR = 16;

    private static final int LONGITUD_IDENTIFICADOR_BASE64 = 24;
    private static final int LONGITUD_HMAC_BASE64 = 44;

    private final String accessKeyId;
    private final SecretKeySpec llaveCompartida;
    private final SecureRandom generadorAleatorio;

    public AutenticacionLlaveCompartida(String accessKeyId)
            throws GeneralSecurityException {

        if (!ACCESS_KEY_ID_AUTORIZADO.equals(accessKeyId)) {
            throw new IllegalStateException(
                    "Identificador de acceso no autorizado.");
        }

        this.accessKeyId = accessKeyId;
        this.llaveCompartida = obtenerLlaveCompartida();
        this.generadorAleatorio = new SecureRandom();

        Mac mac = Mac.getInstance(ALGORITMO);
        mac.init(llaveCompartida);
    }

    public MensajeAutenticado crearMensajeAutenticado(
            String contenido, String direccion)
            throws GeneralSecurityException {

        validarDireccion(direccion);

        if (contenido == null || contenido.isEmpty()) {
            throw new IllegalArgumentException(
                    "El contenido del mensaje es obligatorio.");
        }

        long fechaGeneracion = System.currentTimeMillis();
        String identificadorMensaje = generarIdentificadorMensaje();

        byte[] hmac = calcularHmac(
                direccion,
                accessKeyId,
                fechaGeneracion,
                identificadorMensaje,
                contenido);

        return new MensajeAutenticado(
                accessKeyId,
                fechaGeneracion,
                identificadorMensaje,
                contenido,
                Base64.getEncoder().encodeToString(hmac));
    }

    public boolean verificarAutenticidadMensaje(
            MensajeAutenticado mensaje, String direccion)
            throws GeneralSecurityException {

        validarDireccion(direccion);

        if (mensaje == null
                || !accessKeyId.equals(mensaje.getAccessKeyId())
                || mensaje.getFechaGeneracion() <= 0
                || mensaje.getIdentificadorMensaje() == null
                || mensaje.getContenido() == null
                || mensaje.getContenido().isEmpty()
                || mensaje.getHmac() == null) {

            return false;
        }

        if (mensaje.getIdentificadorMensaje().length()
                != LONGITUD_IDENTIFICADOR_BASE64
                || mensaje.getHmac().length()
                != LONGITUD_HMAC_BASE64) {

            return false;
        }

        byte[] identificador;
        byte[] hmacRecibido;

        try {

            identificador = Base64.getDecoder().decode(
                    mensaje.getIdentificadorMensaje());

            hmacRecibido = Base64.getDecoder().decode(mensaje.getHmac());

        } catch (IllegalArgumentException ex) {
            return false;
        }

        if (identificador.length != TAMANO_IDENTIFICADOR
                || hmacRecibido.length != TAMANO_HMAC) {
            return false;
        }

        String identificadorCanonico = Base64.getEncoder()
                .encodeToString(identificador);
        
        if (!identificadorCanonico.equals(mensaje.getIdentificadorMensaje())) {
            return false;
        }

        byte[] hmacEsperado;

        try {
            hmacEsperado = calcularHmac(
                    direccion,
                    mensaje.getAccessKeyId(),
                    mensaje.getFechaGeneracion(),
                    mensaje.getIdentificadorMensaje(),
                    mensaje.getContenido());
        } catch (IllegalArgumentException ex) {
            return false;
        }

        return MessageDigest.isEqual(hmacEsperado, hmacRecibido);
    }

    private byte[] calcularHmac(
            String direccion,
            String accessKeyId,
            long fechaGeneracion,
            String identificadorMensaje,
            String contenido)
            throws GeneralSecurityException {

        Mac mac = Mac.getInstance(ALGORITMO);
        mac.init(llaveCompartida);

        byte[] datos = prepararDatosParaHmac(
                direccion,
                accessKeyId,
                fechaGeneracion,
                identificadorMensaje,
                contenido);
        
        try {
            return mac.doFinal(datos);
        } finally {
            Arrays.fill(datos, (byte) 0);
        }
    }

    private byte[] prepararDatosParaHmac(
            String direccion,
            String accessKeyId,
            long fechaGeneracion,
            String identificadorMensaje,
            String contenido) {

        ByteArrayOutputStream memoria = new ByteArrayOutputStream();

        try (DataOutputStream salida = new DataOutputStream(memoria)) {

            escribirCadena(salida, direccion);
            escribirCadena(salida, accessKeyId);
            salida.writeLong(fechaGeneracion);
            escribirCadena(salida, identificadorMensaje);
            escribirCadena(salida, contenido);

            salida.flush();

            return memoria.toByteArray();

        } catch (IOException ex) {
            throw new IllegalStateException(
                    "No fue posible preparar los datos para el HMAC.",
                    ex);
        }
    }

    private void escribirCadena(
            DataOutputStream salida, String contenido)
            throws IOException {

        if (!StandardCharsets.UTF_8.newEncoder().canEncode(contenido)) {
            throw new IllegalArgumentException(
                    "El contenido contiene caracteres Unicode inválidos.");
        }

        byte[] bytes = contenido.getBytes(StandardCharsets.UTF_8);

        try {
            salida.writeInt(bytes.length);
            salida.write(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private SecretKeySpec obtenerLlaveCompartida() {

        String contenido = System.getenv(VARIABLE_ENTORNO_PSK);

        if (contenido == null || contenido.isEmpty()) {
            throw new IllegalStateException(
                    "La llave compartida no está configurada.");
        }

        byte[] llave;

        try {
            llave = Base64.getDecoder().decode(contenido);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(
                    "La llave compartida tiene un formato inválido.", ex);
        }

        try {
            if (llave.length != TAMANO_LLAVE) {
                throw new IllegalStateException(
                        "La llave compartida debe tener exactamente 32 bytes.");
            }
            return new SecretKeySpec(llave, ALGORITMO);
        } finally {
            Arrays.fill(llave, (byte) 0);
        }
    }

    private String generarIdentificadorMensaje() {

        byte[] identificador = new byte[TAMANO_IDENTIFICADOR];

        generadorAleatorio.nextBytes(identificador);

        return Base64.getEncoder().encodeToString(identificador);
    }

    private void validarDireccion(String direccion) {

        if (!PROXY_SERVIDOR.equals(direccion)
                && !SERVIDOR_PROXY.equals(direccion)) {

            throw new IllegalArgumentException(
                    "Dirección de comunicación inválida.");
        }
    }
}