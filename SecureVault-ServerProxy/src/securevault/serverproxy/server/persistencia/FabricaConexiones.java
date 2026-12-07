package securevault.serverproxy.server.persistencia;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Properties;
import securevault.serverproxy.server.configuracion.ConfiguracionBD;


public final class FabricaConexiones {

    private static final int TIEMPO_CONEXION_MS = 5000;
    private static final int TIEMPO_LECTURA_MS = 10000;
    private static final String ZONA_HORARIA_SERVIDOR = "America/Mexico_City";
    private static final String MODO_TLS = "REQUIRED";
    private static final boolean PERMITIR_RECUPERACION_CLAVE_PUBLICA = false;

    private final ConfiguracionBD configuracion;
    private final String url;


    public FabricaConexiones(ConfiguracionBD configuracion) {
        this.configuracion = Objects.requireNonNull(configuracion, "Se requiere la configuración JDBC.");
        url = "jdbc:mysql://" + configuracion.getHost() + ":" + configuracion.getPuerto()
                + "/" + configuracion.getEsquema();
        try {
            Class.forName(configuracion.getDriver());
        } catch (ClassNotFoundException | LinkageError | SecurityException causa) {
            throw new IllegalStateException("No se pudo cargar el controlador JDBC de MySQL.", causa);
        }
    }

    public Connection abrir(TipoConexion tipo) throws SQLException {
        Properties opciones = new Properties();
        opciones.setProperty("user", configuracion.getUsuario(tipo));
        opciones.setProperty("password", configuracion.getContrasenia(tipo));
        opciones.setProperty("connectTimeout", Integer.toString(TIEMPO_CONEXION_MS));
        opciones.setProperty("socketTimeout", Integer.toString(TIEMPO_LECTURA_MS));
        opciones.setProperty("serverTimezone", ZONA_HORARIA_SERVIDOR);
        opciones.setProperty("sslMode", MODO_TLS);
        opciones.setProperty("allowPublicKeyRetrieval", Boolean.toString(PERMITIR_RECUPERACION_CLAVE_PUBLICA));

        try {
            return DriverManager.getConnection(url, opciones);
        } catch (SQLException causa) {
            throw new SQLException("No se pudo abrir la conexión JDBC.",
                    causa.getSQLState(), causa.getErrorCode(), causa);
        }
    }
}
