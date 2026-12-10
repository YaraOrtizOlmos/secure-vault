package securevault.cliente.servicios;

import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.UsuarioDTO;

/**
 *
 * @author sebas
 */
public interface IAutenticacionServicio {
    
    // Valida credenciales, genera/envia el codigo MFA y devuelve el idVerificacion
    String validarCredenciales(String usuario, char[] contrasenia)
            throws CredencialesInvalidasException,
            ErrorBaseDatosException,
            ErrorConexionException,
            ErrorServicioException;

    // Verifica el codigo MFA y devuelve el usuario autenticado con su token
    UsuarioDTO verificarCodigoMfa(String idVerificacion, char[] codigo)
            throws CredencialesInvalidasException,
            ErrorBaseDatosException,
            ErrorConexionException,
            ErrorServicioException;

    String reenviarCodigoMfa(String idVerificacion)
            throws ErrorBaseDatosException,
            ErrorConexionException,
            ErrorServicioException;

    void cerrarSesion(String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;
    
}
