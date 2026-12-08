package securevault.cliente.servicios;

import java.util.List;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.modelos.OrdenFinancieraDTO;

/**
 *
 * @author sebas
 */
public interface IOrdenServicio {
    
    void registrarOrden(OrdenFinancieraDTO orden, String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    List<OrdenFinancieraDTO> consultarMisSolicitudes(String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    List<OrdenFinancieraDTO> consultarOrdenesPendientes(String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    void evaluarOrden(int idOrden, String decision, byte[] firmaAutorizador, String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;

    byte[] descargarDocumento(int idDocumento, String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException;
    
}
