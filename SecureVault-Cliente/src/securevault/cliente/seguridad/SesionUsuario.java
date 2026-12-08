package securevault.cliente.seguridad;

import securevault.cliente.modelos.UsuarioDTO;

/**
 *
 * @author sebas
 */
public class SesionUsuario {
    
    private static UsuarioDTO usuarioActual;

    private SesionUsuario() {}

    public static void iniciarSesion(UsuarioDTO usuario) {
        usuarioActual = usuario;
    }

    public static UsuarioDTO getUsuarioActual() {
        return usuarioActual;
    }

    public static String getTokenAcceso() {
        return (usuarioActual != null) ? usuarioActual.getTokenAcceso() : null;
    }

    public static String getNombreUsuario() {
        return (usuarioActual != null) ? usuarioActual.getNombreUsuario() : null;
    }

    public static String getRol() {
        return (usuarioActual != null) ? usuarioActual.getRol() : null;
    }

    public static boolean haySesionActiva() {
        return usuarioActual != null && usuarioActual.getTokenAcceso() != null;
    }

    public static void cerrarSesion() {
        usuarioActual = null;
    }
}
