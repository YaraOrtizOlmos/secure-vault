package securevault.serverproxy.server.servicios;

import com.google.gson.JsonObject;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import securevault.serverproxy.comunicacion.CodigosRespuesta;
import securevault.serverproxy.server.modelos.ResultadoAutorizacion;
import securevault.serverproxy.server.modelos.Rol;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.TokenRevocadoDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.JwtUtil;

public final class ServicioAutorizacion {

    private final JwtUtil jwtUtil;
    private final UsuarioDAO usuarioDAO;
    private final TokenRevocadoDAO tokenRevocadoDAO;
    private final EventoSeguridadDAO eventoSeguridadDAO;

    public ServicioAutorizacion(JwtUtil jwtUtil) {

        this.jwtUtil = jwtUtil;
        this.usuarioDAO = new UsuarioDAO();
        this.tokenRevocadoDAO = new TokenRevocadoDAO();
        this.eventoSeguridadDAO = new EventoSeguridadDAO();
    }

    public ResultadoAutorizacion validarSesion(String token)
            throws SQLException {

        JsonObject claims = jwtUtil.verificarToken(token);

        if (claims == null) {
            return rechazarAutorizacion(
                    CodigosRespuesta.TOKEN_INVALIDO,
                    null,
                    TipoEventoSeguridad.TOKEN_INVALIDO,
                    "El token de acceso no es válido.");
        }

        int idUsuario = claims.get("sub").getAsInt();
        String rolToken = claims.get("role").getAsString();

        if (jwtUtil.haExpirado(claims)) {
            return rechazarAutorizacion(
                    CodigosRespuesta.TOKEN_EXPIRADO,
                    null,
                    TipoEventoSeguridad.TOKEN_INVALIDO,
                    "El token de acceso ha expirado.");
        }

        byte[] tokenHash = calcularHashToken(token);

        try {
            if (tokenRevocadoDAO.esTokenRevocado(tokenHash)) {
                return rechazarAutorizacion(
                        CodigosRespuesta.TOKEN_REVOCADO,
                        null,
                        TipoEventoSeguridad.TOKEN_INVALIDO,
                        "El token de acceso ha sido revocado.");
            }
        } finally {
            Arrays.fill(tokenHash, (byte) 0);
        }

        Rol rol = usuarioDAO.obtenerRolUsuarioActivo(idUsuario);

        if (rol == null) {
            return rechazarAutorizacion(
                    CodigosRespuesta.ACCESO_DENEGADO,
                    null,
                    TipoEventoSeguridad.ACCESO_NO_AUTORIZADO,
                    "El usuario no existe o se encuentra inactivo.");
        }

        if (!rol.getDescripcion().equals(rolToken)) {
            return rechazarAutorizacion(
                    CodigosRespuesta.ACCESO_DENEGADO,
                    idUsuario,
                    TipoEventoSeguridad.ACCESO_NO_AUTORIZADO,
                    "El rol del token no coincide con el rol vigente.");
        }

        return new ResultadoAutorizacion(
                CodigosRespuesta.AUTORIZADO,
                idUsuario,
                rol.getDescripcion());
    }

    public ResultadoAutorizacion autorizarOperacion(
            String token, String... rolesPermitidos)
            throws SQLException {

        ResultadoAutorizacion resultado = validarSesion(token);

        if (!resultado.estaAutorizado()) {
            return resultado;
        }

        if (rolesPermitidos != null) {

            for (String rolPermitido : rolesPermitidos) {

                if (resultado.getRol().equals(rolPermitido)) {
                    return resultado;
                }
            }
        }

        return rechazarAutorizacion(
                CodigosRespuesta.ACCESO_DENEGADO,
                resultado.getIdUsuario(),
                TipoEventoSeguridad.ACCESO_NO_AUTORIZADO,
                "El usuario no tiene permisos para realizar la operación.");
    }

    public String cerrarSesion(String token) throws SQLException {

        JsonObject claims = jwtUtil.verificarToken(token);

        if (claims == null) {
            return rechazarAutorizacion(
                    CodigosRespuesta.TOKEN_INVALIDO,
                    null,
                    TipoEventoSeguridad.TOKEN_INVALIDO,
                    "El token de acceso no es válido.").getCodigo();
        }

        if (jwtUtil.haExpirado(claims)) {
            return rechazarAutorizacion(
                    CodigosRespuesta.TOKEN_EXPIRADO,
                    null,
                    TipoEventoSeguridad.TOKEN_INVALIDO,
                    "El token de acceso ha expirado.").getCodigo();
        }

        int idUsuario = claims.get("sub").getAsInt();

        Instant fechaExpiracion = Instant.ofEpochSecond(
                claims.get("exp").getAsLong());

        byte[] tokenHash = calcularHashToken(token);

        try {

            if (tokenRevocadoDAO.esTokenRevocado(tokenHash)) {
                return rechazarAutorizacion(
                        CodigosRespuesta.TOKEN_REVOCADO,
                        null,
                        TipoEventoSeguridad.TOKEN_INVALIDO,
                        "El token de acceso ha sido revocado.").getCodigo();
            }

            try (Connection conexion =
                    ConexionBD.abrir(TipoConexion.AUTENTICACION)) {

                conexion.setAutoCommit(false);

                try {

                    boolean registrado =
                            tokenRevocadoDAO.registrarTokenRevocado(
                                    conexion,
                                    idUsuario,
                                    tokenHash,
                                    fechaExpiracion);

                    if (!registrado) {
                        throw new SQLException(
                                "No fue posible revocar el token.");
                    }

                    eventoSeguridadDAO.registrarEvento(
                            conexion,
                            idUsuario,
                            null,
                            TipoEventoSeguridad.CIERRE_SESION,
                            "El usuario cerró su sesión.");

                    conexion.commit();

                } catch (SQLException | RuntimeException e) {

                    try {
                        conexion.rollback();
                    } catch (SQLException errorRollback) {
                        e.addSuppressed(errorRollback);
                    }

                    throw e;
                }

            } catch (SQLException e) {

                if (e.getErrorCode() == 1062
                        && tokenRevocadoDAO.esTokenRevocado(tokenHash)) {

                    return rechazarAutorizacion(
                            CodigosRespuesta.TOKEN_REVOCADO,
                            null,
                            TipoEventoSeguridad.TOKEN_INVALIDO,
                            "El token de acceso ha sido revocado.").getCodigo();
                }

                throw e;
            }

            return CodigosRespuesta.SESION_CERRADA;

        } finally {
            Arrays.fill(tokenHash, (byte) 0);
        }
    }

    private ResultadoAutorizacion rechazarAutorizacion(
            String codigo,
            Integer idUsuario,
            TipoEventoSeguridad tipoEvento,
            String descripcion) throws SQLException {

        eventoSeguridadDAO.registrarEvento(
                idUsuario,
                null,
                tipoEvento,
                descripcion,
                TipoConexion.AUTENTICACION);

        return new ResultadoAutorizacion(codigo);
    }

    private byte[] calcularHashToken(String token) {

        byte[] contenido = token.getBytes(StandardCharsets.UTF_8);

        try {

            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            return digest.digest(contenido);

        } catch (NoSuchAlgorithmException e) {

            throw new IllegalStateException(
                    "No fue posible calcular el hash del token.", e);

        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }
}
