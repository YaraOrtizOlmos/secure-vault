package securevault.serverproxy.server.seguridad;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import securevault.serverproxy.server.correo.ServicioCorreo;

public final class CodigoVerificacionUtil {

    private static final int LONGITUD_IDENTIFICADOR_BYTES = 16;
    private final SecureRandom generadorAleatorio = new SecureRandom();

    public char[] generarCodigo() {
        char[] codigo = new char[ServicioCorreo.LONGITUD_CODIGO];

        for (int i = 0; i < codigo.length; i++) {
            codigo[i] = (char) ('0' + generadorAleatorio.nextInt(10));
        }

        return codigo;
    }

    public byte[] calcularHash(char[] codigo) {
        byte[] bytesCodigo = new byte[codigo.length];

        try {
            for (int i = 0; i < codigo.length; i++) {
                bytesCodigo[i] = (byte) codigo[i];
            }

            return MessageDigest.getInstance("SHA-256").digest(bytesCodigo);
            
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(
                    "No se pudo calcular el hash del código.", e);
        } finally {
            Arrays.fill(bytesCodigo, (byte) 0);
        }
    }

    public String generarIdVerificacion() {

        byte[] identificador = new byte[LONGITUD_IDENTIFICADOR_BYTES];

        try {
            generadorAleatorio.nextBytes(identificador);

            return Base64.getUrlEncoder()
                    .withoutPadding()
                    .encodeToString(identificador);

        } finally {
            Arrays.fill(identificador, (byte) 0);
        }
    }

    public boolean esFormatoValido(char[] codigo) {

        if (codigo == null || codigo.length != ServicioCorreo.LONGITUD_CODIGO) {
            return false;
        }

        for (char caracter : codigo) {
            if (caracter < '0' || caracter > '9') {
                return false;
            }
        }
        return true;
    }

    public boolean verificarCodigo(char[] codigo, byte[] hashEsperado) {

        if (!esFormatoValido(codigo) || hashEsperado == null) {
            return false;
        }

        byte[] hashRecibido = calcularHash(codigo);

        try {
            return MessageDigest.isEqual(hashEsperado, hashRecibido);
        } finally {
            Arrays.fill(hashRecibido, (byte) 0);
        }
    }
}