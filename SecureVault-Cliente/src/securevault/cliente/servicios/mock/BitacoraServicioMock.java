package securevault.cliente.servicios.mock;

import java.util.List;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.modelos.RegistroBitacoraSeguridadDTO;
import securevault.cliente.servicios.IBitacoraServicio;

/**
 *
 * @author sebas
 */
public class BitacoraServicioMock implements IBitacoraServicio {

    @Override
    public List<RegistroBitacoraSeguridadDTO> consultarBitacora(String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }

    @Override
    public boolean ejecutarAuditoria(String tokenAcceso) throws ErrorBaseDatosException, ErrorConexionException {
        throw new UnsupportedOperationException("Not supported yet."); // Generated from nbfs://nbhost/SystemFileSystem/Templates/Classes/Code/GeneratedMethodBody
    }
    
}
