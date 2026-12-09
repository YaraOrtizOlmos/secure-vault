package securevault.serverproxy.proxy.seguridad;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import securevault.serverproxy.comunicacion.MensajeCifrado;
import securevault.serverproxy.configuracion.ConfiguracionProxy;

public final class CifradoHibrido {

    private static final String ALGORITMO_RSA = "RSA/ECB/OAEPPadding";
    private static final String ALGORITMO_AES = "AES/GCM/NoPadding";

    private static final int TAMANO_RSA_BITS = 2048;
    private static final int TAMANO_RSA_BYTES = 256;
    private static final int TAMANO_LLAVE_AES = 16;
    private static final int TAMANO_IV = 12;
    private static final int TAMANO_ETIQUETA_GCM = 128;

    private static final OAEPParameterSpec PARAMETROS_OAEP =
            new OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    MGF1ParameterSpec.SHA256,
                    PSource.PSpecified.DEFAULT);
    
    private final PrivateKey llavePrivadaProxy;
    private final SecureRandom generadorAleatorio;

    public CifradoHibrido() throws IOException, GeneralSecurityException {
        this.llavePrivadaProxy = cargarLlavePrivadaProxy();
        this.generadorAleatorio = new SecureRandom();
    }

    public byte[] recuperarLlaveAES(String llaveCifrada)
            throws GeneralSecurityException {

        byte[] bytesLlaveCifrada = decodificarBase64(llaveCifrada);

        if (bytesLlaveCifrada.length != TAMANO_RSA_BYTES) {
            throw new GeneralSecurityException(
                    "Longitud de llave cifrada inválida.");
        }

        Cipher descifrador = Cipher.getInstance(ALGORITMO_RSA);

        descifrador.init(
                Cipher.DECRYPT_MODE,
                llavePrivadaProxy,
                PARAMETROS_OAEP);

        byte[] llaveAES = descifrador.doFinal(bytesLlaveCifrada);

        if (llaveAES.length != TAMANO_LLAVE_AES) {
            Arrays.fill(llaveAES, (byte) 0);

            throw new GeneralSecurityException(
                    "Longitud de llave AES inválida.");
        }

        return llaveAES;
    }

    public String descifrarSolicitud(
            MensajeCifrado mensaje,
            byte[] llaveAES)
            throws GeneralSecurityException {

        validarLlaveAES(llaveAES);

        if (mensaje == null) {
            throw new GeneralSecurityException(
                    "Mensaje cifrado obligatorio.");
        }

        byte[] iv = decodificarBase64(mensaje.getIv());

        if (iv.length != TAMANO_IV) {
            throw new GeneralSecurityException(
                    "Longitud de IV inválida.");
        }

        byte[] datosCifrados =
                decodificarBase64(mensaje.getDatosCifrados());

        if (datosCifrados.length < TAMANO_ETIQUETA_GCM / Byte.SIZE) {
            throw new GeneralSecurityException(
                    "Contenido cifrado incompleto.");
        }

        SecretKeySpec especificacionLlave = new SecretKeySpec(llaveAES, "AES");

        GCMParameterSpec parametrosGcm =
                new GCMParameterSpec(TAMANO_ETIQUETA_GCM, iv);

        Cipher descifrador = Cipher.getInstance(ALGORITMO_AES);

        descifrador.init(
                Cipher.DECRYPT_MODE,
                especificacionLlave,
                parametrosGcm);

        byte[] datosDescifrados =
                descifrador.doFinal(datosCifrados);

        try {

            return StandardCharsets.UTF_8
                    .newDecoder()
                    .decode(ByteBuffer.wrap(datosDescifrados))
                    .toString();

        } catch (CharacterCodingException ex) {
            throw new GeneralSecurityException(
                    "El contenido descifrado no es UTF-8 válido.",
                    ex);

        } finally {
            Arrays.fill(datosDescifrados, (byte) 0);
        }
    }

    public MensajeCifrado cifrarRespuesta(
            String respuesta,
            byte[] llaveAES,
            String ivSolicitud)
            throws GeneralSecurityException {

        validarLlaveAES(llaveAES);

        if (respuesta == null || respuesta.isEmpty()) {
            throw new IllegalArgumentException(
                    "El contenido de la respuesta es obligatorio.");
        }

        byte[] ivAnterior = decodificarBase64(ivSolicitud);

        if (ivAnterior.length != TAMANO_IV) {
            throw new GeneralSecurityException("Longitud de IV inválida.");
        }

        byte[] iv = generarVectorInicializacion(ivAnterior);

        SecretKeySpec especificacionLlave = new SecretKeySpec(llaveAES, "AES");

        GCMParameterSpec parametrosGcm =
                new GCMParameterSpec(TAMANO_ETIQUETA_GCM, iv);

        Cipher cifrador = Cipher.getInstance(ALGORITMO_AES);

        cifrador.init(
                Cipher.ENCRYPT_MODE,
                especificacionLlave,
                parametrosGcm);

        byte[] datosPlanos = respuesta.getBytes(StandardCharsets.UTF_8);

        try {
            byte[] datosCifrados = cifrador.doFinal(datosPlanos);

            return new MensajeCifrado(
                    null,
                    Base64.getEncoder().encodeToString(iv),
                    Base64.getEncoder().encodeToString(
                            datosCifrados));

        } finally {
            Arrays.fill(datosPlanos, (byte) 0);
        }
    }

    private byte[] generarVectorInicializacion(byte[] ivAnterior) {
        byte[] iv = new byte[TAMANO_IV];

        do {
            generadorAleatorio.nextBytes(iv);
        } while (Arrays.equals(iv, ivAnterior));

        return iv;
    }

    private PrivateKey cargarLlavePrivadaProxy()
            throws IOException, GeneralSecurityException {

        byte[] bytesLlave = Files.readAllBytes(
                ConfiguracionProxy.getRutaClavePrivada());

        try {

            PKCS8EncodedKeySpec especificacionLlave =
                    new PKCS8EncodedKeySpec(bytesLlave);

            PrivateKey llave = KeyFactory.getInstance("RSA")
                    .generatePrivate(especificacionLlave);

            if (!(llave instanceof RSAPrivateKey)
                    || ((RSAPrivateKey) llave)
                            .getModulus().bitLength() != TAMANO_RSA_BITS) {
                throw new GeneralSecurityException(
                        "Tamaño de llave RSA no permitido.");
            }

            return llave;

        } finally {
            Arrays.fill(bytesLlave, (byte) 0);
        }
    }

    private static byte[] decodificarBase64(String contenido)
            throws GeneralSecurityException {
        
        if (contenido == null || contenido.isEmpty()) {
            throw new GeneralSecurityException(
                    "Contenido Base64 obligatorio.");
        }

        try {
            return Base64.getDecoder().decode(contenido);
        } catch (IllegalArgumentException ex) {
            throw new GeneralSecurityException(
                    "Contenido Base64 inválido.", ex);
        }
    }

    private static void validarLlaveAES(byte[] llaveAES) {
        if (llaveAES == null || llaveAES.length != TAMANO_LLAVE_AES) {
            throw new IllegalArgumentException(
                    "La llave AES debe tener exactamente 16 bytes.");
        }
    }
}