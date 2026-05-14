using System.Collections.Generic;
using WinScanner.Models;

namespace WinScanner.Detectors
{
    public interface IDetector
    {
        string Name
        {
            get;
        }
        List<Finding> Scan();
    }
}