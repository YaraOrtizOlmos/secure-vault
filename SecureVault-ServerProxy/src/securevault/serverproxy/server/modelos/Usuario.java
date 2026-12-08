package securevault.serverproxy.server.modelos;

public final class Usuario {

    private final int idUsuario;
    private final Rol rol;
    private final String nombreCompleto;
    private final String nombreUsuario;
    private final String contraseniaHash;
    private final String correo;
    private final boolean activo;

    public Usuario(int idUsuario, Rol rol, String nombreCompleto,
            String nombreUsuario, String contraseniaHash,
            String correo, boolean activo) {
        this.idUsuario = idUsuario;
        this.rol = rol;
        this.nombreCompleto = nombreCompleto;
        this.nombreUsuario = nombreUsuario;
        this.contraseniaHash = contraseniaHash;
        this.correo = correo;
        this.activo = activo;
    }

    public int getIdUsuario() {
        return idUsuario;
    }

    public Rol getRol() {
        return rol;
    }

    public String getNombreCompleto() {
        return nombreCompleto;
    }

    public String getNombreUsuario() {
        return nombreUsuario;
    }

    public String getContraseniaHash() {
        return contraseniaHash;
    }

    public String getCorreo() {
        return correo;
    }

    public boolean isActivo() {
        return activo;
    }
}