package securevault.serverproxy.server.seguridad;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.serverproxy.comunicacion.ValidadorMensajes;

public final class JwtUtil {

    private static final String ALGORITMO = "HmacSHA256";
    private static final String VARIABLE_ENTORNO_JWT = "SECUREVAULT_JWT_SECRET";

    private static final String EMISOR = "SecureVault";
    private static final String AUDIENCIA = "SecureVault-Cliente";

    private static final int TAMANO_LLAVE = 32;
    private static final int TAMANO_FIRMA = 32;
    private static final int VIGENCIA_SEGUNDOS = 900;
    private static final int LONGITUD_MAXIMA_TOKEN = 4096;

    private final SecretKeySpec llaveJWT;

    public JwtUtil() {
        this.llaveJWT = obtenerLlaveJWT();
    }

    public String generarToken(int idUsuario, String rol) {

        if (idUsuario <= 0 || rol == null || rol.trim().isEmpty()
                || !StandardCharsets.UTF_8.newEncoder().canEncode(rol)) {
            throw new IllegalArgumentException(
                    "Los datos para generar el token son inválidos.");
        }

        long fechaEmision = Instant.now().getEpochSecond();
        long fechaExpiracion = fechaEmision + VIGENCIA_SEGUNDOS;

        JsonObject header = new JsonObject();
        header.addProperty("alg", "HS256");
        header.addProperty("typ", "JWT");

        JsonObject payload = new JsonObject();
        payload.addProperty("iss", EMISOR);
        payload.addProperty("aud", AUDIENCIA);
        payload.addProperty("sub", String.valueOf(idUsuario));
        payload.addProperty("role", rol);
        payload.addProperty("iat", fechaEmision);
        payload.addProperty("exp", fechaExpiracion);
        payload.addProperty("jti", UUID.randomUUID().toString());

        String headerCodificado = codificarBase64Url(
                header.toString().getBytes(StandardCharsets.UTF_8));

        String payloadCodificado = codificarBase64Url(
                payload.toString().getBytes(StandardCharsets.UTF_8));

        String contenido = headerCodificado + "." + payloadCodificado;

        byte[] firma = calcularFirma(contenido);

        try {
            String token = contenido + "." + codificarBase64Url(firma);

            if (token.length() > LONGITUD_MAXIMA_TOKEN) {
                throw new IllegalArgumentException(
                        "El token excede la longitud permitida.");
            }

            return token;

        } finally {
            Arrays.fill(firma, (byte) 0);
        }
    }

    public JsonObject verificarToken(String token) {

        if (token == null || token.isEmpty()
                || token.length() > LONGITUD_MAXIMA_TOKEN) {
            return null;
        }

        String[] segmentos = token.split("\\.", -1);

        if (segmentos.length != 3) {
            return null;
        }

        byte[] firmaRecibida = null;
        byte[] firmaEsperada = null;

        try {
            JsonObject header = interpretarSegmento(segmentos[0]);

            if (!validarHeader(header)) {
                return null;
            }

            firmaRecibida = decodificarBase64Url(segmentos[2]);

            if (firmaRecibida.length != TAMANO_FIRMA) {
                return null;
            }

            firmaEsperada = calcularFirma(
                    segmentos[0] + "." + segmentos[1]);

            if (!MessageDigest.isEqual(firmaEsperada, firmaRecibida)) {
                return null;
            }

            JsonObject claims = interpretarSegmento(segmentos[1]);

            return validarClaims(claims) ? claims : null;

        } catch (IllegalArgumentException | JsonParseException
                | CharacterCodingException | ArithmeticException e) {
            return null;
        } finally {
            if (firmaRecibida != null) {
                Arrays.fill(firmaRecibida, (byte) 0);
            }

            if (firmaEsperada != null) {
                Arrays.fill(firmaEsperada, (byte) 0);
            }
        }
    }

    public boolean haExpirado(JsonObject claims) {

        long fechaExpiracion = claims.get("exp")
                .getAsBigDecimal().longValueExact();

        return Instant.now().getEpochSecond() >= fechaExpiracion;
    }

    private boolean validarHeader(JsonObject header) {

        return header.size() == 2
                && "HS256".equals(obtenerCadena(header, "alg"))
                && "JWT".equals(obtenerCadena(header, "typ"));
    }

    private boolean validarClaims(JsonObject claims) {

        if (claims.size() != 7
                || !EMISOR.equals(obtenerCadena(claims, "iss"))
                || !AUDIENCIA.equals(obtenerCadena(claims, "aud"))) {
            return false;
        }

        String sujeto = obtenerCadena(claims, "sub");
        String rol = obtenerCadena(claims, "role");
        String identificador = obtenerCadena(claims, "jti");

        if (sujeto == null || rol == null || rol.trim().isEmpty()
                || identificador == null) {
            return false;
        }

        int idUsuario = Integer.parseInt(sujeto);

        if (idUsuario <= 0 || !String.valueOf(idUsuario).equals(sujeto)) {
            return false;
        }

        UUID idToken = UUID.fromString(identificador);

        if (!idToken.toString().equals(identificador)
                || idToken.version() != 4
                || idToken.variant() != 2) {
            return false;
        }

        long fechaEmision = obtenerFecha(claims, "iat");
        long fechaExpiracion = obtenerFecha(claims, "exp");
        long fechaActual = Instant.now().getEpochSecond();

        return fechaEmision > 0
                && fechaEmision <= fechaActual
                && fechaExpiracion > fechaEmision
                && fechaExpiracion - fechaEmision == VIGENCIA_SEGUNDOS;
    }

    private String obtenerCadena(JsonObject objeto, String nombre) {

        JsonElement elemento = objeto.get(nombre);

        if (elemento == null || !elemento.isJsonPrimitive()
                || !elemento.getAsJsonPrimitive().isString()) {
            return null;
        }

        return elemento.getAsString();
    }

    private long obtenerFecha(JsonObject claims, String nombre) {

        JsonElement elemento = claims.get(nombre);

        if (elemento == null || !elemento.isJsonPrimitive()
                || !elemento.getAsJsonPrimitive().isNumber()) {

            throw new IllegalArgumentException(
                    "La fecha del token es inválida.");
        }

        return elemento.getAsBigDecimal().longValueExact();
    }

    private JsonObject interpretarSegmento(String segmento)
            throws CharacterCodingException {

        byte[] contenido = decodificarBase64Url(segmento);

        String json = StandardCharsets.UTF_8.newDecoder()
                .decode(ByteBuffer.wrap(contenido))
                .toString();

        return ValidadorMensajes.obtenerObjetoJson(json);
    }

    private String codificarBase64Url(byte[] contenido) {

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(contenido);
    }

    private byte[] decodificarBase64Url(String contenido) {

        if (contenido.isEmpty()) {
            throw new IllegalArgumentException(
                    "El segmento del token está vacío.");
        }

        byte[] datos = Base64.getUrlDecoder().decode(contenido);

        if (!codificarBase64Url(datos).equals(contenido)) {
            throw new IllegalArgumentException(
                    "La codificación del token es inválida.");
        }

        return datos;
    }

    private byte[] calcularFirma(String contenido) {

        try {
            Mac mac = Mac.getInstance(ALGORITMO);
            mac.init(llaveJWT);

            return mac.doFinal(
                    contenido.getBytes(StandardCharsets.US_ASCII));

        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(
                    "No se pudo calcular la firma del token.", e);
        }
    }

    private SecretKeySpec obtenerLlaveJWT() {

        String contenido = System.getenv(VARIABLE_ENTORNO_JWT);

        if (contenido == null || contenido.isEmpty()) {
            throw new IllegalStateException(
                    "La llave JWT no está configurada.");
        }

        byte[] llave;

        try {
            llave = Base64.getDecoder().decode(contenido);

        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                    "La llave JWT tiene un formato inválido.", e);
        }

        try {
            if (llave.length != TAMANO_LLAVE) {
                throw new IllegalStateException(
                        "La llave JWT debe tener exactamente 32 bytes.");
            }

            return new SecretKeySpec(llave, ALGORITMO);

        } finally {
            Arrays.fill(llave, (byte) 0);
        }
    }
}
