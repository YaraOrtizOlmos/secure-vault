package securevault.serverproxy.server.configuracion;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import securevault.serverproxy.server.persistencia.TipoConexion;


public final class ConfiguracionBD {

    private static final String PROPIEDAD_RUTA = "securevault.db.config";
    private static final int PUERTO_MINIMO = 1;
    private static final int PUERTO_MAXIMO = 65535;

    private final String driver;
    private final String host;
    private final int puerto;
    private final String esquema;
    private final Map<TipoConexion, String> contrasenias;

    private ConfiguracionBD(Properties propiedades) {
        driver = validarValorFijo(propiedades, "db.driver", "com.mysql.cj.jdbc.Driver");
        host = validarValorFijo(propiedades, "db.host", "localhost");
        puerto = leerPuerto(propiedades);
        esquema = validarValorFijo(propiedades, "db.name", "securevault");
        contrasenias = new EnumMap<>(TipoConexion.class);

        for (TipoConexion tipo : TipoConexion.values()) {
            String prefijo = tipo.getPrefijoPropiedades();
            validarValorFijo(propiedades, prefijo + ".user", tipo.getUsuario());
            contrasenias.put(tipo, leerRequerida(propiedades, prefijo + ".password"));
        }
    }

    public static ConfiguracionBD cargar() {
        Properties propiedades = new Properties();
        try (Reader lector = Files.newBufferedReader(leerRuta(), StandardCharsets.UTF_8)) {
            propiedades.load(lector);
        } catch (IOException | IllegalArgumentException | SecurityException causa) {
            throw new IllegalStateException("No se pudo cargar la configuración JDBC.", causa);
        }
        return new ConfiguracionBD(propiedades);
    }

    private static Path leerRuta() {
        String valor = System.getProperty(PROPIEDAD_RUTA);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException("Se requiere la propiedad JVM " + PROPIEDAD_RUTA + ".");
        }

        Path ruta;
        try {
            ruta = Paths.get(valor);
        } catch (InvalidPathException causa) {
            throw new IllegalStateException("La ruta de configuración JDBC no es válida.");
        }
        if (!ruta.isAbsolute() || !Files.isRegularFile(ruta)) {
            throw new IllegalStateException("La configuración JDBC requiere una ruta absoluta a un archivo regular.");
        }
        return ruta;
    }

    private static String leerRequerida(Properties propiedades, String clave) {
        String valor = propiedades.getProperty(clave);
        if (valor == null || valor.isEmpty()) {
            throw new IllegalStateException("Se requiere la propiedad " + clave + ".");
        }
        return valor;
    }

    private static String validarValorFijo(Properties propiedades, String clave, String esperado) {
        String valor = leerRequerida(propiedades, clave);
        if (!esperado.equals(valor)) {
            throw new IllegalStateException("Valor inválido para la propiedad " + clave + ".");
        }
        return valor;
    }

    private static int leerPuerto(Properties propiedades) {
        String valor = leerRequerida(propiedades, "db.port");
        if (valor.matches("[0-9]{1,5}")) {
            int puerto = Integer.parseInt(valor);
            if (puerto >= PUERTO_MINIMO && puerto <= PUERTO_MAXIMO) {
                return puerto;
            }
        }
        throw new IllegalStateException("La propiedad db.port debe indicar un puerto entre 1 y 65535.");
    }

    public String getDriver() {
        return driver;
    }

    public String getHost() {
        return host;
    }

    public int getPuerto() {
        return puerto;
    }

    public String getEsquema() {
        return esquema;
    }

    public String getUsuario(TipoConexion tipo) {
        return Objects.requireNonNull(tipo, "El tipo de conexión es obligatorio.").getUsuario();
    }

    public String getContrasenia(TipoConexion tipo) {
        return contrasenias.get(Objects.requireNonNull(tipo, "El tipo de conexión es obligatorio."));
    }
}
