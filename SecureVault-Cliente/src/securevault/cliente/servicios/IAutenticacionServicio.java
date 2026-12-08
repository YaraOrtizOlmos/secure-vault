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
    
    // Valida credenciales, genera/envia el codigo MFA y devuelve el idVerificacion
    String validarCredenciales(String usuario, char[] contrasenia)
            throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException;

    // Verifica el codigo MFA y, si es valido, devuelve el UsuarioDTO con su token de acceso
    UsuarioDTO verificarCodigoMfa(String idVerificacion, char[] codigo)
            throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException;

    String reenviarCodigoMfa(String idVerificacion)
            throws ErrorBaseDatosException, ErrorConexionException;

    void cerrarSesion(String tokenAcceso)
            throws ErrorConexionException;
    
}
