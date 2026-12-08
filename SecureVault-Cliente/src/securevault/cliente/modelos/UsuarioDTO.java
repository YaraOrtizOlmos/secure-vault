package securevault.cliente.modelos;

/**
 *
 * @author sebas
 */
public class UsuarioDTO {
    
    private int idUsuario;
    private String nombreCompleto;
    private String nombreUsuario;
    private String rol;
    private String tokenAcceso;

    public UsuarioDTO() {}

    public UsuarioDTO(int idUsuario, String nombreCompleto, String nombreUsuario, String rol, String tokenAcceso) {
        this.idUsuario = idUsuario;
        this.nombreCompleto = nombreCompleto;
        this.nombreUsuario = nombreUsuario;
        this.rol = rol;
        this.tokenAcceso = tokenAcceso;
    }

    public int getIdUsuario() { return idUsuario; }
    public void setIdUsuario(int idUsuario) { this.idUsuario = idUsuario; }

    public String getNombreCompleto() { return nombreCompleto; }
    public void setNombreCompleto(String nombreCompleto) { this.nombreCompleto = nombreCompleto; }

    public String getNombreUsuario() { return nombreUsuario; }
    public void setNombreUsuario(String nombreUsuario) { this.nombreUsuario = nombreUsuario; }

    public String getRol() { return rol; }
    public void setRol(String rol) { this.rol = rol; }

    public String getTokenAcceso() { return tokenAcceso; }
    public void setTokenAcceso(String tokenAcceso) { this.tokenAcceso = tokenAcceso; }
}
