package securevault.serverproxy.server.servicios;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import securevault.serverproxy.comunicacion.CodigosRespuesta;
import securevault.serverproxy.server.correo.ServicioCorreo;
import securevault.serverproxy.server.modelos.CodigoVerificacion;
import securevault.serverproxy.server.modelos.EstadoCodigoVerificacion;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;
import securevault.serverproxy.server.modelos.ResultadoMFA;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.CodigoVerificacionDAO;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.CodigoVerificacionUtil;

public final class ServicioMFA {

    private static final int MAXIMO_INTENTOS = 5;
    private static final int MAXIMO_REENVIOS = 3;
    private static final int ESPERA_REENVIO_SEGUNDOS = 60;
    private static final int DURACION_MAXIMA_SEGUNDOS = 600;
    private static final int MAXIMO_VERIFICACIONES = 1000;

    private final CodigoVerificacionDAO codigoDAO = new CodigoVerificacionDAO();
    private final UsuarioDAO usuarioDAO = new UsuarioDAO();
    private final EventoSeguridadDAO eventoDAO = new EventoSeguridadDAO();
    private final CodigoVerificacionUtil codigoUtil = new CodigoVerificacionUtil();
    private final ServicioCorreo servicioCorreo;
    private final Map<String, VerificacionPendiente> verificacionesPendientes =
            new HashMap<>();

    public ServicioMFA(ServicioCorreo servicioCorreo) {
        this.servicioCorreo = servicioCorreo;
    }

    public ResultadoMFA solicitarCodigoVerificacion(
            int idUsuario,
            Integer idOrden,
            OperacionCodigoVerificacion operacion)
            throws SQLException {

        boolean esInicioSesion =
                operacion == OperacionCodigoVerificacion.INICIO_SESION;

        if (operacion == null || esInicioSesion != (idOrden == null)) {
            return ResultadoMFA.error(
                    CodigosRespuesta.VERIFICACION_INVALIDA);
        }

        String correo = usuarioDAO.obtenerCorreoUsuarioActivo(idUsuario);

        if (correo == null) {
            return ResultadoMFA.error(
                    CodigosRespuesta.ACCESO_DENEGADO);
        }

        depurarVerificaciones(obtenerFechaActual());

        if (esInicioSesion) {
            cancelarInicioSesionPendiente(idUsuario);
        } else if (existeVerificacionEvaluacion(idUsuario, idOrden)) {
            return ResultadoMFA.error(
                    CodigosRespuesta.VERIFICACION_INVALIDA);
        }

        if (verificacionesPendientes.size() >= MAXIMO_VERIFICACIONES) {
            return ResultadoMFA.error(
                    CodigosRespuesta.SERVICIO_NO_DISPONIBLE);
        }

        return emitirCodigo(
                correo, idUsuario, idOrden, operacion, null, null);
    }

    public ResultadoMFA verificarCodigo(String idVerificacion, char[] codigo,
            Integer idUsuario, Integer idOrden,
            OperacionCodigoVerificacion operacion) throws SQLException {

        try {
            VerificacionPendiente verificacion = verificacionesPendientes.get(idVerificacion);

            if (!esContextoValido(verificacion, idUsuario, idOrden, operacion)) {
                return registrarFallo(null, CodigosRespuesta.VERIFICACION_INVALIDA);
            }

            try {
                String resultado = verificarCodigoRegistrado(verificacion, codigo);

                switch (resultado) {
                    case CodigosRespuesta.CODIGO_VERIFICADO:
                        verificacionesPendientes.remove(idVerificacion);
                        return ResultadoMFA.codigoVerificado(verificacion.idUsuario,
                                verificacion.idOrden, verificacion.operacion);

                    case CodigosRespuesta.CODIGO_EXPIRADO:
                        if (haExpiradoVerificacion(verificacion, obtenerFechaActual())) {
                            verificacionesPendientes.remove(idVerificacion);
                        }
                        break;

                    case CodigosRespuesta.CODIGO_INVALIDO:
                        break;

                    case CodigosRespuesta.ACCESO_DENEGADO:
                        verificacionesPendientes.remove(idVerificacion);
                        return ResultadoMFA.error(resultado);

                    default:
                        verificacionesPendientes.remove(idVerificacion);
                        break;
                }

                return registrarFallo(verificacion, resultado);

            } catch (SQLException | RuntimeException e) {
                verificacionesPendientes.remove(idVerificacion);
                throw e;
            }
        } finally {
            if (codigo != null) {
                Arrays.fill(codigo, '\0');
            }
        }
    }

    public ResultadoMFA reenviarCodigo(String idVerificacion, Integer idUsuario,
            Integer idOrden, OperacionCodigoVerificacion operacion) throws SQLException {

        VerificacionPendiente verificacion = verificacionesPendientes.get(idVerificacion);

        if (!esContextoValido(verificacion, idUsuario, idOrden, operacion)) {
            return registrarFallo(null, CodigosRespuesta.VERIFICACION_INVALIDA);
        }

        String correo;

        try {
            Instant fechaActual = obtenerFechaActual();

            if (haExpiradoVerificacion(verificacion, fechaActual)) {
                cancelarVerificacion(idVerificacion, verificacion);
                return registrarFallo(verificacion, CodigosRespuesta.CODIGO_EXPIRADO);
            }

            if (verificacion.reenvios >= MAXIMO_REENVIOS) {
                return ResultadoMFA.error(CodigosRespuesta.LIMITE_REENVIOS_ALCANZADO);
            }

            if (!puedeReenviar(verificacion, fechaActual)) {
                return ResultadoMFA.error(CodigosRespuesta.REENVIO_NO_DISPONIBLE);
            }

            correo = usuarioDAO.obtenerCorreoUsuarioActivo(verificacion.idUsuario);

            if (correo == null) {
                cancelarVerificacion(idVerificacion, verificacion);
                return ResultadoMFA.error(CodigosRespuesta.ACCESO_DENEGADO);
            }
        } catch (SQLException | RuntimeException e) {
            verificacionesPendientes.remove(idVerificacion);
            invalidarCodigo(verificacion, e);
            throw e;
        }

        return emitirCodigo(correo, verificacion.idUsuario, verificacion.idOrden,
                verificacion.operacion, idVerificacion, verificacion);
    }

    private ResultadoMFA emitirCodigo(String correo, int idUsuario,
            Integer idOrden, OperacionCodigoVerificacion operacion,
            String idAnterior, VerificacionPendiente anterior) throws SQLException {

        char[] codigo = codigoUtil.generarCodigo();
        String resultado = anterior == null
                ? CodigosRespuesta.MFA_REQUERIDO : CodigosRespuesta.CODIGO_REENVIADO;

        try {
            VerificacionPendiente nueva = null;

            try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION)) {
                conexion.setAutoCommit(false);

                try {
                    Instant fechaActual;

                    if (anterior != null) {
                        CodigoVerificacion registro = obtenerCodigo(conexion, anterior);
                        fechaActual = codigoDAO.obtenerFechaActualBD(conexion);
                        resultado = comprobarReenvio(registro, anterior, fechaActual);

                        if (!CodigosRespuesta.REENVIO_NO_DISPONIBLE.equals(resultado)) {
                            invalidarCodigo(conexion, registro);
                        }
                    } else {
                        fechaActual = codigoDAO.obtenerFechaActualBD(conexion);
                    }

                    if (CodigosRespuesta.MFA_REQUERIDO.equals(resultado)
                            || CodigosRespuesta.CODIGO_REENVIADO.equals(resultado)) {

                        int idCodigo = registrarCodigo(conexion, idUsuario,
                                idOrden, operacion, codigo);

                        Instant fechaInicio = anterior == null
                                ? fechaActual : anterior.fechaInicio;

                        int reenvios = anterior == null ? 0 : anterior.reenvios + 1;

                        nueva = new VerificacionPendiente(idCodigo, idUsuario,
                                idOrden, operacion, fechaInicio, reenvios);
                    }

                    conexion.commit();
                } catch (SQLException | RuntimeException e) {
                    revertirTransaccion(conexion, e);
                    throw e;
                }
            } catch (SQLException | RuntimeException e) {
                if (anterior != null) {
                    verificacionesPendientes.remove(idAnterior);
                    invalidarCodigo(anterior, e);
                }

                if (nueva != null) {
                    invalidarCodigo(nueva, e);
                }

                throw e;
            }

            if (CodigosRespuesta.REENVIO_NO_DISPONIBLE.equals(resultado)) {
                return ResultadoMFA.error(resultado);
            }

            if (anterior != null) {
                verificacionesPendientes.remove(idAnterior);
            }

            if (nueva == null) {
                return registrarFallo(anterior, resultado);
            }

            return enviarCodigo(correo, codigo, nueva, resultado);
        } finally {
            Arrays.fill(codigo, '\0');
        }
    }

    private String verificarCodigoRegistrado(VerificacionPendiente verificacion,
            char[] codigo) throws SQLException {

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION)) {
            conexion.setAutoCommit(false);

            try {
                boolean usuarioActivo = usuarioDAO.esUsuarioActivo(conexion, verificacion.idUsuario);
                CodigoVerificacion registro = obtenerCodigo(conexion, verificacion);
                Instant fechaActual = codigoDAO.obtenerFechaActualBD(conexion);

                String resultado = usuarioActivo
                        ? comprobarCodigo(registro, verificacion, fechaActual)
                        : CodigosRespuesta.ACCESO_DENEGADO;

                if (resultado == null) {
                    resultado = procesarIntento(conexion, registro, verificacion, codigo);
                } else {
                    invalidarCodigo(conexion, registro);
                }

                conexion.commit();
                return resultado;
            } catch (SQLException | RuntimeException e) {
                revertirTransaccion(conexion, e);
                throw e;
            }
        }
    }

    private String comprobarCodigo(CodigoVerificacion registro,
            VerificacionPendiente verificacion, Instant fechaActual) {

        if (registro == null) {
            return CodigosRespuesta.VERIFICACION_INVALIDA;
        }

        if (haExpiradoVerificacion(verificacion, fechaActual)) {
            return CodigosRespuesta.CODIGO_EXPIRADO;
        }

        switch (registro.getEstado()) {
            case VENCIDO:
                return CodigosRespuesta.CODIGO_EXPIRADO;

            case VIGENTE:
                break;

            default:
                return CodigosRespuesta.VERIFICACION_INVALIDA;
        }

        if (fechaActual.isBefore(registro.getFechaGeneracion())) {
            return CodigosRespuesta.VERIFICACION_INVALIDA;
        }

        if (!fechaActual.isBefore(registro.getFechaExpiracion())) {
            return CodigosRespuesta.CODIGO_EXPIRADO;
        }

        if (registro.getIntentos() >= MAXIMO_INTENTOS) {
            return CodigosRespuesta.LIMITE_INTENTOS_ALCANZADO;
        }

        return null;
    }

    private String procesarIntento(Connection conexion, CodigoVerificacion registro,
            VerificacionPendiente verificacion, char[] codigo) throws SQLException {

        byte[] hash = registro.getCodigoHash();
        boolean codigoCorrecto;

        try {
            codigoCorrecto = codigoUtil.verificarCodigo(codigo, hash);
        } finally {
            if (hash != null) {
                Arrays.fill(hash, (byte) 0);
            }
        }

        boolean actualizado;
        String resultado;

        if (codigoCorrecto) {
            actualizado = codigoDAO.actualizarEstadoCodigo(conexion,
                    registro.getIdCodigo(), EstadoCodigoVerificacion.USADO);

            resultado = CodigosRespuesta.CODIGO_VERIFICADO;
        } else {
            int intentos = registro.getIntentos() + 1;
            boolean limiteAlcanzado = intentos >= MAXIMO_INTENTOS;

            EstadoCodigoVerificacion estado = limiteAlcanzado
                    ? EstadoCodigoVerificacion.CANCELADO
                    : EstadoCodigoVerificacion.VIGENTE;

            actualizado = codigoDAO.registrarIntentoFallido(conexion,
                    registro.getIdCodigo(), intentos, estado);

            resultado = limiteAlcanzado
                    ? CodigosRespuesta.LIMITE_INTENTOS_ALCANZADO : CodigosRespuesta.CODIGO_INVALIDO;
        }

        if (!actualizado) {
            Instant fechaActual = codigoDAO.obtenerFechaActualBD(conexion);
            invalidarCodigo(conexion, registro);

            return !fechaActual.isBefore(registro.getFechaExpiracion())
                    ? CodigosRespuesta.CODIGO_EXPIRADO : CodigosRespuesta.VERIFICACION_INVALIDA;
        }

        if (codigoCorrecto && haExpiradoVerificacion(
                verificacion, codigoDAO.obtenerFechaActualBD(conexion))) {
            return CodigosRespuesta.CODIGO_EXPIRADO;
        }

        return resultado;
    }

    private String comprobarReenvio(CodigoVerificacion registro,
            VerificacionPendiente verificacion, Instant fechaActual) {

        if (registro == null) {
            return CodigosRespuesta.VERIFICACION_INVALIDA;
        }

        if (haExpiradoVerificacion(verificacion, fechaActual)) {
            return CodigosRespuesta.CODIGO_EXPIRADO;
        }

        switch (registro.getEstado()) {
            case VIGENTE:
            case VENCIDO:
                break;

            default:
                return CodigosRespuesta.VERIFICACION_INVALIDA;
        }

        if (fechaActual.isBefore(registro.getFechaGeneracion())) {
            return CodigosRespuesta.VERIFICACION_INVALIDA;
        }

        if (registro.getIntentos() >= MAXIMO_INTENTOS) {
            return CodigosRespuesta.LIMITE_INTENTOS_ALCANZADO;
        }

        if (!puedeReenviar(verificacion, fechaActual)) {
            return CodigosRespuesta.REENVIO_NO_DISPONIBLE;
        }

        return CodigosRespuesta.CODIGO_REENVIADO;
    }

    private ResultadoMFA enviarCodigo(String correo, char[] codigo,
            VerificacionPendiente verificacion, String resultado) throws SQLException {

        try {
            servicioCorreo.enviarCodigoVerificacion(correo, codigo, verificacion.operacion);

            int vigencia = confirmarEnvio(verificacion);

            if (vigencia < 0) {
                return ResultadoMFA.error(CodigosRespuesta.VERIFICACION_INVALIDA);
            }

            if (vigencia == 0) {
                return ResultadoMFA.error(CodigosRespuesta.CODIGO_EXPIRADO);
            }

            String idVerificacion;
            do {
                idVerificacion = codigoUtil.generarIdVerificacion();
            } while (verificacionesPendientes.containsKey(idVerificacion));

            verificacionesPendientes.put(idVerificacion, verificacion);
            return ResultadoMFA.codigoEnviado(resultado, idVerificacion, vigencia);

        } catch (IOException e) {
            try {
                invalidarCodigo(verificacion);
            } catch (SQLException | RuntimeException errorInvalidacion) {
                SQLException error = new SQLException(
                        "No se pudo completar el envío del código de verificación.", e);
                error.addSuppressed(errorInvalidacion);
                throw error;
            }

            return ResultadoMFA.error(CodigosRespuesta.ERROR_ENVIO_CODIGO);

        } catch (SQLException | RuntimeException e) {
            invalidarCodigo(verificacion, e);
            throw e;
        }
    }

    private int confirmarEnvio(VerificacionPendiente verificacion) throws SQLException {

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION)) {
            conexion.setAutoCommit(false);

            try {
                CodigoVerificacion registro = obtenerCodigo(conexion, verificacion);
                Instant fechaActual = codigoDAO.obtenerFechaActualBD(conexion);

                if (registro == null) {
                    conexion.commit();
                    return -1;
                }

                switch (registro.getEstado()) {
                    case VENCIDO:
                        conexion.commit();
                        return 0;

                    case VIGENTE:
                        break;

                    default:
                        conexion.commit();
                        return -1;
                }

                int vigencia = calcularVigenciaRestante(registro, verificacion, fechaActual);

                if (vigencia <= 0) {
                    invalidarCodigo(conexion, registro);
                }

                conexion.commit();
                verificacion.fechaUltimoEnvio = fechaActual;
                return vigencia;
            } catch (SQLException | RuntimeException e) {
                revertirTransaccion(conexion, e);
                throw e;
            }
        }
    }

    private int registrarCodigo(Connection conexion, int idUsuario,
            Integer idOrden, OperacionCodigoVerificacion operacion,
            char[] codigo) throws SQLException {

        byte[] hash = codigoUtil.calcularHash(codigo);

        try {
            return codigoDAO.registrarCodigo(conexion, idUsuario, idOrden, operacion, hash);
        } finally {
            Arrays.fill(hash, (byte) 0);
        }
    }

    private void invalidarCodigo(Connection conexion,
            CodigoVerificacion registro) throws SQLException {

        if (registro == null || registro.getEstado() != EstadoCodigoVerificacion.VIGENTE) {
            return;
        }

        boolean actualizado = codigoDAO.actualizarEstadoCodigo(conexion,
                registro.getIdCodigo(), EstadoCodigoVerificacion.CANCELADO)
                || codigoDAO.actualizarEstadoCodigo(conexion,
                        registro.getIdCodigo(), EstadoCodigoVerificacion.VENCIDO);

        if (!actualizado) {
            throw new SQLException("No se pudo invalidar el código de verificación.");
        }
    }

    private void invalidarCodigo(VerificacionPendiente verificacion) throws SQLException {

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION)) {
            conexion.setAutoCommit(false);

            try {
                invalidarCodigo(conexion, obtenerCodigo(conexion, verificacion));
                conexion.commit();
            } catch (SQLException | RuntimeException e) {
                revertirTransaccion(conexion, e);
                throw e;
            }
        }
    }

    private void invalidarCodigo(VerificacionPendiente verificacion, Throwable errorOriginal) {
        try {
            invalidarCodigo(verificacion);
        } catch (SQLException | RuntimeException e) {
            errorOriginal.addSuppressed(e);
        }
    }

    private void cancelarVerificacion(String idVerificacion,
            VerificacionPendiente verificacion) throws SQLException {

        verificacionesPendientes.remove(idVerificacion);
        invalidarCodigo(verificacion);
    }

    private void cancelarInicioSesionPendiente(int idUsuario) throws SQLException {

        Iterator<VerificacionPendiente> iterador = verificacionesPendientes.values().iterator();

        while (iterador.hasNext()) {
            VerificacionPendiente verificacion = iterador.next();

            if (verificacion.idUsuario == idUsuario
                    && verificacion.operacion == OperacionCodigoVerificacion.INICIO_SESION) {
                iterador.remove();
                invalidarCodigo(verificacion);
            }
        }
    }

    boolean estaVerificacionPendiente(String idVerificacion) {
        return verificacionesPendientes.containsKey(idVerificacion);
    }

    private boolean existeVerificacionEvaluacion(int idUsuario, int idOrden) {
        for (VerificacionPendiente verificacion
                : verificacionesPendientes.values()) {
            if (verificacion.idUsuario == idUsuario
                    && Objects.equals(verificacion.idOrden, idOrden)
                    && verificacion.operacion
                    != OperacionCodigoVerificacion.INICIO_SESION) {

                return true;
            }
        }

        return false;
    }

    private void depurarVerificaciones(Instant fechaActual) throws SQLException {

        Iterator<VerificacionPendiente> iterador = verificacionesPendientes.values().iterator();

        while (iterador.hasNext()) {
            VerificacionPendiente verificacion = iterador.next();

            if (haExpiradoVerificacion(verificacion, fechaActual)) {
                iterador.remove();
                invalidarCodigo(verificacion);
            }
        }
    }

    private boolean esContextoValido(VerificacionPendiente verificacion,
            Integer idUsuario, Integer idOrden, OperacionCodigoVerificacion operacion) {

        if (verificacion == null || verificacion.operacion != operacion
                || !Objects.equals(verificacion.idOrden, idOrden)) {
            return false;
        }

        return operacion == OperacionCodigoVerificacion.INICIO_SESION
                ? idUsuario == null : Objects.equals(verificacion.idUsuario, idUsuario);
    }

    private boolean puedeReenviar(VerificacionPendiente verificacion, Instant fechaActual) {
        return !fechaActual.isBefore(
                verificacion.fechaUltimoEnvio.plusSeconds(ESPERA_REENVIO_SEGUNDOS));
    }

    private boolean haExpiradoVerificacion(VerificacionPendiente verificacion,
            Instant fechaActual) {

        return !fechaActual.isBefore(
                verificacion.fechaInicio.plusSeconds(DURACION_MAXIMA_SEGUNDOS));
    }

    private int calcularVigenciaRestante(CodigoVerificacion registro,
            VerificacionPendiente verificacion, Instant fechaActual) {

        Instant limiteProceso = verificacion.fechaInicio.plusSeconds(DURACION_MAXIMA_SEGUNDOS);
        Instant expiracion = registro.getFechaExpiracion();
        Instant limite = expiracion.isBefore(limiteProceso) ? expiracion : limiteProceso;

        return (int) Math.max(0, Duration.between(fechaActual, limite).getSeconds());
    }

    private CodigoVerificacion obtenerCodigo(Connection conexion,
            VerificacionPendiente verificacion) throws SQLException {

        return codigoDAO.obtenerCodigoParaVerificacion(conexion, verificacion.idCodigo,
                verificacion.idUsuario, verificacion.idOrden, verificacion.operacion);
    }

    private Instant obtenerFechaActual() throws SQLException {
        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION)) {
            return codigoDAO.obtenerFechaActualBD(conexion);
        }
    }

    private ResultadoMFA registrarFallo(VerificacionPendiente verificacion,
            String resultado) throws SQLException {

        Integer idUsuario = null;
        Integer idOrden = null;

        if (verificacion != null) {
            idUsuario = verificacion.idUsuario;
            idOrden = verificacion.idOrden;
        }

        boolean expirado = CodigosRespuesta.CODIGO_EXPIRADO.equals(resultado);

        TipoEventoSeguridad tipoEvento = expirado
                ? TipoEventoSeguridad.MFA_VENCIDO : TipoEventoSeguridad.MFA_INVALIDO;

        String descripcion = expirado
                ? "Código o proceso MFA vencido." : "Verificación MFA no satisfactoria.";

        eventoDAO.registrarEvento(idUsuario, idOrden, tipoEvento,
                descripcion, TipoConexion.AUTENTICACION);

        return ResultadoMFA.error(resultado);
    }

    private void revertirTransaccion(Connection conexion, Throwable errorOriginal) {
        try {
            conexion.rollback();
        } catch (SQLException e) {
            errorOriginal.addSuppressed(e);
        }
    }

    private static final class VerificacionPendiente {

        private final int idCodigo;
        private final int idUsuario;
        private final Integer idOrden;
        private final OperacionCodigoVerificacion operacion;
        private final Instant fechaInicio;
        private final int reenvios;
        private Instant fechaUltimoEnvio;

        private VerificacionPendiente(int idCodigo, int idUsuario, Integer idOrden,
                OperacionCodigoVerificacion operacion, Instant fechaInicio, int reenvios) {

            this.idCodigo = idCodigo;
            this.idUsuario = idUsuario;
            this.idOrden = idOrden;
            this.operacion = operacion;
            this.fechaInicio = fechaInicio;
            this.reenvios = reenvios;
        }
    }
}