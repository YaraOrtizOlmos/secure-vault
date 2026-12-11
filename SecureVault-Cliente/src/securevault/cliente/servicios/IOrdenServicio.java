package securevault.cliente.servicios;

import java.util.List;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorIntegridadException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.PreparacionOrdenDTO;

/**
 *
 * @author sebas
 */
public interface IOrdenServicio {
    
    PreparacionOrdenDTO prepararRegistroOrden(String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;

    void registrarOrden(OrdenFinancieraDTO orden, String tokenAcceso)
            throws ErrorIntegridadException,
            ErrorConexionException,
            ErrorServicioException;

    List<OrdenFinancieraDTO> consultarMisSolicitudes(String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;

    List<OrdenFinancieraDTO> consultarOrdenesPendientes(String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;

    OrdenFinancieraDTO consultarDetalleOrden(int idOrden, String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;

    String iniciarEvaluacionOrden(
            int idOrden, String decision, String tokenAcceso)
            throws ErrorIntegridadException,
            ErrorConexionException,
            ErrorServicioException;

    PreparacionEvaluacionDTO confirmarMfaEvaluacion(
            String idVerificacion, char[] codigo, String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;

    String reenviarMfaEvaluacion(String idVerificacion, String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;

    void registrarEvaluacionOrden(
            int idOrden,
            String decision,
            long fechaEvaluacionEpochMillis,
            byte[] firmaAutorizador,
            String tokenAcceso)
            throws ErrorIntegridadException,
            ErrorConexionException,
            ErrorServicioException;

    byte[] descargarDocumento(int idDocumento, String tokenAcceso)
            throws ErrorConexionException,
            ErrorServicioException;
    
}
