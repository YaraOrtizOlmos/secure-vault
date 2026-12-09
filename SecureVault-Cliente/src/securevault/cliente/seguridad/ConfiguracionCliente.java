package securevault.cliente.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

/**
 *
 * @author sebas
 */
public class ConfiguracionCliente {
    
    private static final String CARPETA_PRINCIPAL = "cliente";
    private static final String CARPETA_CONFIGURACION = "securevault-config";
    private static final String ARCHIVO_PROPIEDADES = "cliente.properties";
    private static final String SUFIJO_CLAVE_PRIVADA = "_private.der";

    private static Properties propiedades;

    private ConfiguracionCliente() {
    }

    private static Path obtenerRutaBase() {
        return Paths.get(System.getProperty("user.home"), 
                CARPETA_CONFIGURACION,
                CARPETA_PRINCIPAL
        ).toAbsolutePath().normalize();
    }

    private static void asegurarCarga() throws IOException {
        if (propiedades != null) {
            return;
        }

        Path rutaArchivo = obtenerRutaBase().resolve(ARCHIVO_PROPIEDADES);
        Properties propiedadesCargadas = new Properties();

        // Se lee desde el sistema de archivos externo para mantener la 
        // configuracion fuera del repositorio
        try (InputStream flujoEntrada = Files.newInputStream(rutaArchivo)) {
            propiedadesCargadas.load(flujoEntrada);
        }

        propiedades = propiedadesCargadas;
    }

    public static String obtenerHostProxy() throws IOException {
        asegurarCarga();
        return propiedades.getProperty("proxy.host");
    }

    public static int obtenerPuertoProxy() throws IOException {
        asegurarCarga();
        return Integer.parseInt(propiedades.getProperty("proxy.port"));
    }

    public static byte[] obtenerBytesClavePublicaProxy() throws IOException {
        asegurarCarga();
        String clavePublica = propiedades.getProperty("proxy.clave_publica");

        if (clavePublica == null || clavePublica.trim().isEmpty()) {
            throw new IOException("No se configuró la clave pública del proxy.");
        }

        Path rutaClave = obtenerRutaBase().resolve(clavePublica.trim()).normalize();
        return Files.readAllBytes(rutaClave);
    }

    public static byte[] obtenerBytesClavePrivadaUsuario(String nombreUsuario)
            throws IOException {
        asegurarCarga();
        String directorio = propiedades.getProperty("llaves.directorio");

        if (directorio == null || directorio.trim().isEmpty()) {
            throw new IOException("No se configuró el directorio de llaves.");
        }

        Path directorioLlaves = obtenerRutaBase().resolve(directorio.trim()).normalize();
        Path rutaClave = directorioLlaves.resolve(nombreUsuario + SUFIJO_CLAVE_PRIVADA);

        // Se lee directo a byte[] para cumplir con Read-Once y
        // evitar que la clave pase por un String en el heap
        return Files.readAllBytes(rutaClave);
    }
}
