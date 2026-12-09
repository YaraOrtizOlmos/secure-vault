package securevault.cliente.servicios;

import java.util.List;
import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorIntegridadException;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.PreparacionOrdenDTO;

/**
 *
 * @author sebas
 */
public interface IOrdenServicio {
    
    PreparacionOrdenDTO prepararRegistroOrden(String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    void registrarOrden(OrdenFinancieraDTO orden, String tokenAcceso)
            throws ErrorIntegridadException, ErrorBaseDatosException, ErrorConexionException;

    List<OrdenFinancieraDTO> consultarMisSolicitudes(String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    List<OrdenFinancieraDTO> consultarOrdenesPendientes(String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    OrdenFinancieraDTO consultarDetalleOrden(int idOrden, String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    String iniciarEvaluacionOrden(int idOrden, String decision, String tokenAcceso)
            throws ErrorIntegridadException, ErrorBaseDatosException, ErrorConexionException;

    PreparacionEvaluacionDTO confirmarMfaEvaluacion(String idVerificacion, char[] codigo, String tokenAcceso)
            throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException;

    String reenviarMfaEvaluacion(String idVerificacion, String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    void registrarEvaluacionOrden(int idOrden, String decision, long fechaEvaluacionEpochMillis,
            byte[] firmaAutorizador, String tokenAcceso)
            throws ErrorIntegridadException, ErrorBaseDatosException, ErrorConexionException;

    byte[] descargarDocumento(int idDocumento, String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;
    
}
