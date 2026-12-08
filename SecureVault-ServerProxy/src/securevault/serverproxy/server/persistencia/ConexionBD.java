
package securevault.serverproxy.server.persistencia;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;

public final class ConexionBD {

    private static final Properties propiedades = new Properties();

    static {
        String ruta = System.getProperty("securevault.db.config");

        if (ruta == null || ruta.trim().isEmpty()) {
            throw new IllegalStateException(
                    "No se especificó el archivo database.properties.");
        }

        try (Reader lector = Files.newBufferedReader(
                Paths.get(ruta), StandardCharsets.UTF_8)) {

            propiedades.load(lector);

            String driver = obtenerPropiedad("db.driver");

            if (!"com.mysql.cj.jdbc.Driver".equals(driver)) {
                throw new IllegalStateException(
                        "Driver JDBC no permitido.");
            }

            Class.forName(driver);

        } catch (IOException | ClassNotFoundException causa) {
            throw new IllegalStateException(
                    "No se pudo cargar la configuración JDBC.", causa);
        }

        String url = obtenerPropiedad("db.url");

        if (!"jdbc:mysql://localhost:3306/securevault".equals(url)
                && !"jdbc:mysql://localhost:13306/securevault_it02".equals(url)) {

            throw new IllegalStateException(
                    "URL JDBC no permitida.");
        }

        for (TipoConexion tipo : TipoConexion.values()) {
            String prefijo = tipo.getPrefijoPropiedades();

            if (!tipo.getUsuario().equals(
                    obtenerPropiedad(prefijo + ".user"))) {
                throw new IllegalStateException(
                        "Cuenta JDBC incorrecta para " + tipo.name());
            }

            obtenerPropiedad(prefijo + ".password");
        }
    }

    private ConexionBD() {
    }

    public static Connection abrir(TipoConexion tipo)
            throws SQLException {

        String prefijo = tipo.getPrefijoPropiedades();

        Properties opciones = new Properties();

        opciones.setProperty("user",
                propiedades.getProperty(prefijo + ".user"));

        opciones.setProperty("password",
                propiedades.getProperty(prefijo + ".password"));

        opciones.setProperty("connectTimeout", "5000");
        opciones.setProperty("socketTimeout", "10000");
        opciones.setProperty("serverTimezone", "America/Mexico_City");
        opciones.setProperty("sslMode", "REQUIRED");
        opciones.setProperty("allowPublicKeyRetrieval", "false");

        return DriverManager.getConnection(
                propiedades.getProperty("db.url"), opciones);
    }

    private static String obtenerPropiedad(String clave) {

        String valor = propiedades.getProperty(clave);

        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Falta la propiedad " + clave + ".");
        }

        return valor;
    }
}
