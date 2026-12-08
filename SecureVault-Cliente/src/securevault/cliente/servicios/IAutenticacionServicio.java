package securevault.cliente.servicios;

import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.modelos.UsuarioDTO;

/**
 *
 * @author sebas
 */
public interface IAutenticacionServicio {
    
    void validarCredenciales(String usuario, char[] contrasena)
            throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException;

    void enviarCodigoMfa(String usuario, String operacion)
            throws ErrorBaseDatosException, ErrorConexionException;

    boolean verificarCodigoMfa(String usuario, char[] codigo, String operacion)
            throws ErrorBaseDatosException, ErrorConexionException;

    UsuarioDTO iniciarSesionAutorizada(String usuario)
            throws ErrorBaseDatosException, ErrorConexionException;

    void cerrarSesion(String tokenAcceso)
            throws ErrorConexionException;
    
}
