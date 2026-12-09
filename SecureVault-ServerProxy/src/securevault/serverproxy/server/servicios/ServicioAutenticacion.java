package securevault.serverproxy.server.servicios;

import java.sql.SQLException;
import java.util.Arrays;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.modelos.Usuario;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.PasswordHasher;

public final class ServicioAutenticacion {

    private final UsuarioDAO usuarioDAO;
    private final EventoSeguridadDAO eventoSeguridadDAO;
    private final PasswordHasher passwordHasher;

    public ServicioAutenticacion() {
        this.usuarioDAO = new UsuarioDAO();
        this.eventoSeguridadDAO = new EventoSeguridadDAO();
        this.passwordHasher = new PasswordHasher();
    }

    public Usuario validarCredenciales(String nombreUsuario,
            char[] contrasenia) throws SQLException {

        try {
            if (nombreUsuario == null 
                    || nombreUsuario.trim().isEmpty()
                    || contrasenia == null 
                    || contrasenia.length == 0) {
                throw new IllegalArgumentException(
                        "Las credenciales proporcionadas no son válidas.");
            }

            Usuario usuario = 
                    usuarioDAO.obtenerUsuarioPorNombreUsuario(nombreUsuario);

            if (usuario == null) {
                registrarCredencialesInvalidas(null);
                return null;
            }

            boolean contraseniaValida = passwordHasher.verificar(
                    contrasenia, usuario.getContraseniaHash());

            if (!usuario.isActivo() || !contraseniaValida) {
                registrarCredencialesInvalidas(usuario.getIdUsuario());
                return null;
            }

            return usuario;

        } finally {
            if (contrasenia != null) {
                Arrays.fill(contrasenia, '\0');
            }
        }
    }

    private void registrarCredencialesInvalidas(Integer idUsuario)
            throws SQLException {
        eventoSeguridadDAO.registrarEvento(
                idUsuario,
                null,
                TipoEventoSeguridad.CREDENCIALES_INVALIDAS,
                "Intento de autenticación con credenciales inválidas.",
                TipoConexion.AUTENTICACION);
    }
}