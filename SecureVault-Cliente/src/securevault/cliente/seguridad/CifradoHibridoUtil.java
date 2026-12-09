package securevault.cliente.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import securevault.cliente.servicios.red.MensajeCifrado;

public final class CifradoHibridoUtil {

    private static final String ALGORITMO_RSA = "RSA/ECB/OAEPPadding";
    private static final String ALGORITMO_AES = "AES/GCM/NoPadding";
    private static final int TAMANO_RSA_BITS = 2048;
    private static final int TAMANO_LLAVE_AES_BYTES = 16;
    private static final int TAMANO_IV_BYTES = 12;
    private static final int TAMANO_ETIQUETA_GCM_BITS = 128;

    // Se fija MGF1 en SHA-256 de forma explicita porque Java 8 usa SHA-1 por defecto si no se especifica
    private static final OAEPParameterSpec PARAMETROS_OAEP = new OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT
    );

    private static final SecureRandom GENERADOR_ALEATORIO = new SecureRandom();

    private CifradoHibridoUtil() {}

    public static byte[] generarLlaveAes() {
        byte[] llave = new byte[TAMANO_LLAVE_AES_BYTES];
        GENERADOR_ALEATORIO.nextBytes(llave);
        return llave;
    }

    public static MensajeCifrado cifrarSolicitud(
            byte[] datosPlanos,
            byte[] llaveAes,
            byte[] bytesClavePublicaProxy) throws GeneralSecurityException {

        validarLlaveAes(llaveAes);
        if (datosPlanos == null || datosPlanos.length == 0) {
            throw new IllegalArgumentException("El contenido de la solicitud es obligatorio.");
        }
        if (bytesClavePublicaProxy == null || bytesClavePublicaProxy.length == 0) {
            throw new GeneralSecurityException("La llave pública del proxy es obligatoria.");
        }

        byte[] iv = new byte[TAMANO_IV_BYTES];
        GENERADOR_ALEATORIO.nextBytes(iv);

        byte[] llaveCifrada = cifrarLlaveAesConRsa(llaveAes, bytesClavePublicaProxy);
        byte[] datosCifrados = cifrarConAes(datosPlanos, llaveAes, iv);

        Base64.Encoder codificador = Base64.getEncoder();
        return new MensajeCifrado(
                codificador.encodeToString(llaveCifrada),
                codificador.encodeToString(iv),
                codificador.encodeToString(datosCifrados)
        );
    }

    public static byte[] descifrarRespuesta(
            MensajeCifrado mensajeRespuesta,
            byte[] llaveAes, String ivSolicitud) throws GeneralSecurityException {
        validarLlaveAes(llaveAes);
        if (mensajeRespuesta == null || mensajeRespuesta.getLlaveCifrada() != null) {
            throw new GeneralSecurityException("Mensaje cifrado de respuesta inválido.");
        }
        byte[] iv = decodificarBase64(mensajeRespuesta.getIv());
        byte[] ivAnterior = decodificarBase64(ivSolicitud);
        if (iv.length != TAMANO_IV_BYTES || ivAnterior.length != TAMANO_IV_BYTES) {
            throw new GeneralSecurityException("Longitud de IV inválida.");
        }
        if (Arrays.equals(iv, ivAnterior)) {
            throw new GeneralSecurityException("El proxy devolvió un IV repetido.");
        }
        byte[] datosCifrados = decodificarBase64(mensajeRespuesta.getDatosCifrados());
        if (datosCifrados.length < TAMANO_ETIQUETA_GCM_BITS / Byte.SIZE) {
            throw new GeneralSecurityException("Contenido cifrado incompleto.");
        }

        SecretKeySpec especificacionLlave = new SecretKeySpec(llaveAes, "AES");
        GCMParameterSpec parametrosGcm = new GCMParameterSpec(TAMANO_ETIQUETA_GCM_BITS, iv);

        Cipher descifradorAes = Cipher.getInstance(ALGORITMO_AES);
        descifradorAes.init(Cipher.DECRYPT_MODE, especificacionLlave, parametrosGcm);
        return descifradorAes.doFinal(datosCifrados);
    }

    private static byte[] cifrarConAes(byte[] datosPlanos, byte[] llaveAes, byte[] iv)
            throws GeneralSecurityException {

        SecretKeySpec especificacionLlave = new SecretKeySpec(llaveAes, "AES");
        GCMParameterSpec parametrosGcm = new GCMParameterSpec(TAMANO_ETIQUETA_GCM_BITS, iv);

        Cipher cifradorAes = Cipher.getInstance(ALGORITMO_AES);
        cifradorAes.init(Cipher.ENCRYPT_MODE, especificacionLlave, parametrosGcm);
        return cifradorAes.doFinal(datosPlanos);
    }

    private static byte[] cifrarLlaveAesConRsa(byte[] llaveAes, byte[] bytesClavePublicaProxy)
            throws GeneralSecurityException {

        X509EncodedKeySpec especificacionPublica = new X509EncodedKeySpec(bytesClavePublicaProxy);
        RSAPublicKey llavePublica = (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(especificacionPublica);
        if (llavePublica.getModulus().bitLength() != TAMANO_RSA_BITS) {
            throw new GeneralSecurityException("Tamaño de llave RSA no permitido.");
        }

        Cipher cifradorRsa = Cipher.getInstance(ALGORITMO_RSA);
        cifradorRsa.init(Cipher.ENCRYPT_MODE, llavePublica, PARAMETROS_OAEP);
        return cifradorRsa.doFinal(llaveAes);
    }

    private static byte[] decodificarBase64(String contenido) throws GeneralSecurityException {
        if (contenido == null || contenido.isEmpty()) {
            throw new GeneralSecurityException("Contenido Base64 obligatorio.");
        }
        try {
            return Base64.getDecoder().decode(contenido);
        } catch (IllegalArgumentException ex) {
            throw new GeneralSecurityException("Contenido Base64 inválido.", ex);
        }
    }

    private static void validarLlaveAes(byte[] llaveAes) {
        if (llaveAes == null || llaveAes.length != TAMANO_LLAVE_AES_BYTES) {
            throw new IllegalArgumentException("La llave AES debe tener exactamente 16 bytes (128 bits).");
        }
    }
}