package securevault.cliente.servicios.mock;

import java.util.List;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.servicios.IOrdenServicio;

/**
 *
 * @author sebas
 */
public class OrdenServicioMock implements IOrdenServicio {

    @Override
    public void registrarOrden(OrdenFinancieraDTO orden, String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public List<OrdenFinancieraDTO> consultarMisSolicitudes(String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public List<OrdenFinancieraDTO> consultarOrdenesPendientes(String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public void evaluarOrden(int idOrden, String decision, byte[] firmaAutorizador, String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public byte[] descargarDocumento(int idDocumento, String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }
    
}
