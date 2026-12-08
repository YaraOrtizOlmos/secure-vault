package securevault.serverproxy.server.persistencia.dao;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import securevault.serverproxy.server.modelos.EstadoCodigoVerificacion;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;

public class CodigoVerificacionDAOTest {

    private static final int ID_CODIGO = 17;
    private static final int ID_USUARIO = 29;
    private final CodigoVerificacionDAO dao = new CodigoVerificacionDAO();

    @Test
    public void enlazaElIntentoYEstadoRecibidosDelServicio() throws SQLException {
        JdbcSimulado jdbc = new JdbcSimulado(1);

        assertTrue(dao.registrarIntentoFallido(jdbc.conexion, ID_CODIGO, 5, EstadoCodigoVerificacion.CANCELADO));

        jdbc.comprobarParametros(5, "CANCELADO", ID_CODIGO);
        assertTrue(jdbc.sql.contains("SETINTENTOS=?,ESTADO=?"));
        assertTrue(jdbc.sql.contains("WHEREID_CODIGO=?ANDESTADO='VIGENTE'"));
        assertTrue(jdbc.sql.contains("ANDFECHA_GENERACION<=UTC_TIMESTAMP(3)"));
        assertTrue(jdbc.sql.contains("ANDFECHA_EXPIRACION>UTC_TIMESTAMP(3)"));
        assertTrue(jdbc.sentenciaCerrada);
    }

    @Test
    public void incluyeElLimiteExactoDeVencimientoEnElSql() throws SQLException {
        JdbcSimulado consumo = new JdbcSimulado(1);
        JdbcSimulado vencimiento = new JdbcSimulado(1);

        assertTrue(dao.actualizarEstadoCodigo(consumo.conexion, ID_CODIGO, EstadoCodigoVerificacion.USADO));
        assertTrue(dao.actualizarEstadoCodigo(vencimiento.conexion, ID_CODIGO, EstadoCodigoVerificacion.VENCIDO));

        assertTrue(consumo.sql.contains("WHEREID_CODIGO=?ANDESTADO='VIGENTE'"));
        assertTrue(consumo.sql.contains("ANDFECHA_GENERACION<=UTC_TIMESTAMP(3)"));
        assertTrue(consumo.sql.contains("ANDFECHA_EXPIRACION>UTC_TIMESTAMP(3)"));
        assertTrue(vencimiento.sql.contains("WHEREID_CODIGO=?ANDESTADO='VIGENTE'"));
        assertTrue(vencimiento.sql.contains("ANDFECHA_EXPIRACION<=UTC_TIMESTAMP(3)"));
        consumo.comprobarParametros("USADO", ID_CODIGO);
        vencimiento.comprobarParametros("VENCIDO", ID_CODIGO);
    }

    @Test
    public void devuelveFalsoSiNingunaFilaCumpleLasCondiciones() throws SQLException {
        JdbcSimulado cambioDeEstado = new JdbcSimulado(0);
        JdbcSimulado intento = new JdbcSimulado(0);

        assertFalse(dao.actualizarEstadoCodigo(cambioDeEstado.conexion, ID_CODIGO, EstadoCodigoVerificacion.USADO));
        assertFalse(dao.registrarIntentoFallido(intento.conexion, ID_CODIGO, 2, EstadoCodigoVerificacion.VIGENTE));
        assertTrue(cambioDeEstado.sentenciaCerrada);
        assertTrue(intento.sentenciaCerrada);
    }

    @Test
    public void propagaFalloSqlYCierraSoloElPreparedStatement() {
        JdbcSimulado jdbc = new JdbcSimulado(0);
        jdbc.fallo = new SQLException("Fallo sintético", "40001");

        SQLException recibido = assertThrows(SQLException.class, () -> dao.actualizarEstadoCodigo(
                jdbc.conexion, ID_CODIGO, EstadoCodigoVerificacion.CANCELADO));

        assertSame(jdbc.fallo, recibido);
        assertTrue(jdbc.sentenciaCerrada);
    }

    @Test
    public void enlazaElContextoDeInicioSesionYDevuelveNuloSiNoHayFila() throws SQLException {
        JdbcSimulado jdbc = new JdbcSimulado(0);

        assertNull(dao.obtenerCodigoParaVerificacion(jdbc.conexion, ID_CODIGO, ID_USUARIO,
                null, OperacionCodigoVerificacion.INICIO_SESION));

        assertTrue(jdbc.sql.contains("WHEREID_CODIGO=?ANDID_USUARIO=?ANDID_ORDEN<=>?ANDOPERACION=?"));
        assertTrue(jdbc.sql.endsWith("FORUPDATE"));
        jdbc.comprobarParametros(ID_CODIGO, ID_USUARIO, null, "INICIO_SESION");
        assertTrue(jdbc.resultadoCerrado);
        assertTrue(jdbc.sentenciaCerrada);
    }

    private static final class JdbcSimulado {
        final Connection conexion;
        final Map<Integer, Object> parametros = new HashMap<>();
        boolean sentenciaCerrada;
        boolean resultadoCerrado;
        SQLException fallo;
        String sql;

        JdbcSimulado(int filas) {
            ResultSet resultado = simular(ResultSet.class, (proxy, metodo, argumentos) -> {
                switch (metodo.getName()) {
                    case "next":
                        return false;
                    case "close":
                        resultadoCerrado = true;
                        return null;
                    default:
                        throw new AssertionError("Método ResultSet inesperado: " + metodo.getName());
                }
            });
            PreparedStatement sentencia = simular(PreparedStatement.class, (proxy, metodo, argumentos) -> {
                switch (metodo.getName()) {
                    case "setInt":
                    case "setString":
                        parametros.put((Integer) argumentos[0], argumentos[1]);
                        return null;
                    case "setNull":
                        assertEquals(Types.INTEGER, argumentos[1]);
                        parametros.put((Integer) argumentos[0], null);
                        return null;
                    case "executeQuery":
                        return resultado;
                    case "executeUpdate":
                        if (fallo != null) {
                            throw fallo;
                        }
                        return filas;
                    case "close":
                        sentenciaCerrada = true;
                        return null;
                    default:
                        throw new AssertionError("Método PreparedStatement inesperado: " + metodo.getName());
                }
            });
            conexion = simular(Connection.class, (proxy, metodo, argumentos) -> {
                assertEquals("Una conexión prestada se limita a preparar la consulta",
                        "prepareStatement", metodo.getName());
                sql = ((String) argumentos[0]).toUpperCase(Locale.ROOT).replaceAll("\\s+", "");
                return sentencia;
            });
        }

        void comprobarParametros(Object... esperados) {
            assertEquals(esperados.length, parametros.size());
            for (int posicion = 0; posicion < esperados.length; posicion++) {
                int indiceSql = posicion + 1;
                assertTrue(parametros.containsKey(indiceSql));
                assertEquals("Parámetro " + indiceSql, esperados[posicion], parametros.get(indiceSql));
            }
        }
    }

    private static <T> T simular(Class<T> tipo, InvocationHandler comportamiento) {
        return tipo.cast(Proxy.newProxyInstance(tipo.getClassLoader(), new Class<?>[] {tipo}, comportamiento));
    }
}
