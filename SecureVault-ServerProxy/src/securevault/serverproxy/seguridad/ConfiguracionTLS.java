package securevault.serverproxy.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Enumeration;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import securevault.serverproxy.configuracion.ConfiguracionProxy;
import securevault.serverproxy.configuracion.ConfiguracionServidor;

public final class ConfiguracionTLS {

    private static final String PROTOCOLO = "TLSv1.2";
    private static final String TIPO_ALMACEN = "PKCS12";

    private static final String VARIABLE_PASSWORD_IDENTIDAD =
            "SECUREVAULT_TLS_IDENTIDAD_PASSWORD";

    private static final String VARIABLE_PASSWORD_CONFIANZA =
            "SECUREVAULT_TLS_CONFIANZA_PASSWORD";

    private ConfiguracionTLS() {
    }

    public static SSLContext crearContextoTLSServidor()
            throws IOException, GeneralSecurityException {

        char[] contrasenia = obtenerContrasenia(VARIABLE_PASSWORD_IDENTIDAD);

        try {
            KeyStore almacenIdentidad = cargarAlmacenCertificados(
                    ConfiguracionServidor.getRutaAlmacenIdentidad(),
                    contrasenia);

            validarAlmacenIdentidad(almacenIdentidad);

            KeyManagerFactory fabricaLlaves =
                    KeyManagerFactory.getInstance(
                            KeyManagerFactory.getDefaultAlgorithm());

            fabricaLlaves.init(almacenIdentidad, contrasenia);

            SSLContext contexto = SSLContext.getInstance(PROTOCOLO);

            contexto.init(
                    fabricaLlaves.getKeyManagers(),
                    null,
                    new SecureRandom());

            return contexto;

        } finally {
            Arrays.fill(contrasenia, '\0');
        }
    }

    public static SSLContext crearContextoTLSProxy()
            throws IOException, GeneralSecurityException {

        char[] contrasenia = obtenerContrasenia(VARIABLE_PASSWORD_CONFIANZA);

        try {
            KeyStore almacenConfianza = cargarAlmacenCertificados(
                    ConfiguracionProxy.getRutaAlmacenConfianza(),
                    contrasenia);

            validarAlmacenConfianza(almacenConfianza);

            TrustManagerFactory fabricaConfianza =
                    TrustManagerFactory.getInstance(
                            TrustManagerFactory.getDefaultAlgorithm());

            fabricaConfianza.init(almacenConfianza);

            SSLContext contexto = SSLContext.getInstance(PROTOCOLO);

            contexto.init(
                    null,
                    fabricaConfianza.getTrustManagers(),
                    new SecureRandom());

            return contexto;

        } finally {
            Arrays.fill(contrasenia, '\0');
        }
    }

    private static KeyStore cargarAlmacenCertificados(
            Path ruta, char[] contrasenia)
            throws IOException, GeneralSecurityException {

        KeyStore almacen = KeyStore.getInstance(TIPO_ALMACEN);

        try (InputStream entrada = Files.newInputStream(ruta)) {
            almacen.load(entrada, contrasenia);
        }

        return almacen;
    }

    private static void validarAlmacenIdentidad(KeyStore almacen)
            throws GeneralSecurityException {

        Enumeration<String> alias = almacen.aliases();

        boolean identidadEncontrada = false;

        while (alias.hasMoreElements()) {
            String nombre = alias.nextElement();

            if (almacen.entryInstanceOf(
                    nombre, KeyStore.PrivateKeyEntry.class)) {
                Certificate certificado = almacen.getCertificate(nombre);
                validarCertificado(certificado);

                identidadEncontrada = true;
            }
        }

        if (!identidadEncontrada) {
            throw new GeneralSecurityException(
                    "El almacén no contiene una identidad TLS válida.");
        }
    }

    private static void validarAlmacenConfianza(KeyStore almacen)
            throws GeneralSecurityException {

        Enumeration<String> alias = almacen.aliases();

        boolean certificadoEncontrado = false;

        while (alias.hasMoreElements()) {
            String nombre = alias.nextElement();

            if (!almacen.isCertificateEntry(nombre)) {
                throw new GeneralSecurityException(
                        "El almacén de confianza contiene una entrada inválida.");
            }
            
            Certificate certificado = almacen.getCertificate(nombre);
            validarCertificado(certificado);

            certificadoEncontrado = true;
        }

        if (!certificadoEncontrado) {
            throw new GeneralSecurityException(
                    "El almacén no contiene certificados confiables.");
        }
    }

    private static void validarCertificado(Certificate certificado)
            throws GeneralSecurityException {

        if (!(certificado instanceof X509Certificate)) {
            throw new GeneralSecurityException(
                    "El certificado debe ser de tipo X.509.");
        }

        X509Certificate certificadoX509 = (X509Certificate) certificado;

        certificadoX509.checkValidity();
    }

    private static char[] obtenerContrasenia(String variable) {

        String contrasenia = System.getenv(variable);

        if (contrasenia == null || contrasenia.isEmpty()) {
            throw new IllegalStateException(
                    "No está configurada la contraseña del almacén TLS: "
                    + variable);
        }

        return contrasenia.toCharArray();
    }
}