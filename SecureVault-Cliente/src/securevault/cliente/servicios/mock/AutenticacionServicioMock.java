package securevault.cliente.servicios.mock;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.servicios.IAutenticacionServicio;

/**
 *
 * @author sebas
 */
public class AutenticacionServicioMock implements IAutenticacionServicio {

    private static final char[] CONTRASENIA_PRUEBA = "123456".toCharArray();
    private static final char[] CODIGO_MFA_VALIDO = "123456".toCharArray();
    private static final char[] CODIGO_MFA_VENCIDO = "000000".toCharArray();

    private final Map<String, UsuarioDTO> usuariosRegistrados = new HashMap<>();
    private final Map<String, UsuarioDTO> verificacionesPendientes = new HashMap<>();

    public AutenticacionServicioMock() {
        usuariosRegistrados.put("laurenciolo01",
                new UsuarioDTO(1, "Laurencio Lopez Martinez", "laurenciolo01", "SOLICITANTE", null));
        usuariosRegistrados.put("sebastianba01",
                new UsuarioDTO(5, "Sebastian Barrera Mora", "sebastianba01", "AUTORIZADOR", null));
        usuariosRegistrados.put("yaraor01",
                new UsuarioDTO(9, "Yara Ortiz Olmos", "yaraor01", "AUDITOR", null));
    }

    @Override
    public String validarCredenciales(String usuario, char[] contrasenia)
            throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException {

        if ("errorbd".equalsIgnoreCase(usuario)) {
            throw new ErrorBaseDatosException(
                    "No se pudo iniciar sesión. Error al consultar las credenciales. Intente nuevamente");
        }
        if ("errorred".equalsIgnoreCase(usuario)) {
            throw new ErrorConexionException(
                    "No se pudo iniciar sesión. Ocurrió un fallo de conexión. Intente nuevamente");
        }

        UsuarioDTO encontrado = usuariosRegistrados.get(usuario);
        if (encontrado == null || contrasenia == null || !Arrays.equals(contrasenia, CONTRASENIA_PRUEBA)) {
            throw new CredencialesInvalidasException(
                    "El usuario o contraseña fueron incorrectos. Intente nuevamente");
        }

        String idVerificacion = UUID.randomUUID().toString();
        verificacionesPendientes.put(idVerificacion, encontrado);
        System.out.println("[MOCK MFA] Código enviado para " + usuario + ": 123456 (id: " + idVerificacion + ")");
        return idVerificacion;
    }

    @Override
    public UsuarioDTO verificarCodigoMfa(String idVerificacion, char[] codigo)
            throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException {

        if (codigo == null || !verificacionesPendientes.containsKey(idVerificacion)) {
            throw new CredencialesInvalidasException(
                    "El código ingresado no es correcto. Intente nuevamente.");
        }

        if (Arrays.equals(codigo, CODIGO_MFA_VENCIDO)) {
            throw new CredencialesInvalidasException(
                    "El código que ingresaste no es válido o ya venció. Intenta enviar nuevamente el código.");
        }

        if (!Arrays.equals(codigo, CODIGO_MFA_VALIDO)) {
            throw new CredencialesInvalidasException(
                    "El código ingresado no es correcto. Intente nuevamente.");
        }

        UsuarioDTO usuario = verificacionesPendientes.remove(idVerificacion);
        usuario.setTokenAcceso("mock-jwt-" + UUID.randomUUID().toString());
        return usuario;
    }

    @Override
    public String reenviarCodigoMfa(String idVerificacion)
            throws ErrorBaseDatosException, ErrorConexionException {

        UsuarioDTO usuario = verificacionesPendientes.remove(idVerificacion);
        String nuevoId = UUID.randomUUID().toString();
        if (usuario != null) {
            verificacionesPendientes.put(nuevoId, usuario);
            System.out.println("[MOCK MFA] Código reenviado para " + usuario.getNombreUsuario() + ": 123456");
        }
        return nuevoId;
    }

    @Override
    public void cerrarSesion(String tokenAcceso) throws ErrorConexionException {
        System.out.println("[MOCK] Sesión cerrada para token: " + tokenAcceso);
    }
    
}
