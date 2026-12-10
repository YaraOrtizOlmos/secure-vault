package securevault.cliente.servicios.red;

import java.util.List;
import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorIntegridadException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.PreparacionOrdenDTO;
import securevault.cliente.servicios.IOrdenServicio;

/**
 *
 * @author sebas
 */
public class OrdenServicioRed implements IOrdenServicio {

    @Override
    public PreparacionOrdenDTO prepararRegistroOrden(String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public void registrarOrden(OrdenFinancieraDTO orden, String tokenAcceso) throws ErrorIntegridadException, ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public List<OrdenFinancieraDTO> consultarMisSolicitudes(String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public List<OrdenFinancieraDTO> consultarOrdenesPendientes(String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public OrdenFinancieraDTO consultarDetalleOrden(int idOrden, String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public String iniciarEvaluacionOrden(int idOrden, String decision, String tokenAcceso) throws ErrorIntegridadException, ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public PreparacionEvaluacionDTO confirmarMfaEvaluacion(String idVerificacion, char[] codigo, String tokenAcceso) throws CredencialesInvalidasException, ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public String reenviarMfaEvaluacion(String idVerificacion, String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public void registrarEvaluacionOrden(int idOrden, String decision, long fechaEvaluacionEpochMillis, byte[] firmaAutorizador, String tokenAcceso) throws ErrorIntegridadException, ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public byte[] descargarDocumento(int idDocumento, String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException, ErrorServicioException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }
    
}
