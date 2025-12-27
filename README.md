# For Evaluation
- **[CLICK ME -> Final Report is at https://gitlab.cs.pub.ro/marius_vlad.dumitru/picsc-2025/-/blob/main/final/PICSC_FinalReport_Dumitru_Marius-Vlad.pdf?ref_type=heads](https://gitlab.cs.pub.ro/marius_vlad.dumitru/picsc-2025/-/blob/main/final/PICSC_FinalReport_Dumitru_Marius-Vlad.pdf?ref_type=heads)**
- **[CLICK ME -> Final Presentation is at https://gitlab.cs.pub.ro/marius_vlad.dumitru/picsc-2025/-/blob/main/final/PICSC_FinalPresentation_Dumitru_Marius-Vlad.pdf?ref_type=heads](https://gitlab.cs.pub.ro/marius_vlad.dumitru/picsc-2025/-/blob/main/final/PICSC_FinalPresentation_Dumitru_Marius-Vlad.pdf?ref_type=heads)**
- **[CLICK ME -> Source code is src folder at https://gitlab.cs.pub.ro/marius_vlad.dumitru/picsc-2025/-/tree/main/src?ref_type=heads](https://gitlab.cs.pub.ro/marius_vlad.dumitru/picsc-2025/-/tree/main/src?ref_type=heads)**

# Folder Structure
- **src** - Project source code.
- **src-examples** - source code examples provided by the professor. They are only examples to help me write better code, provided by the professor, and not part of the project actual source code. Put them here for better organization.
- **LaTeX/src** - contains the source .tex files for the final report and final presentation.
- **docs** - helper documentation provided by the professor.
- **final**- contains the final report and final presentation needed for evaluation.

# Introduction
Write a proper introduction here.

# Setup
- Download [Miniconda](https://www.anaconda.com/download/success)

- Create a new conda environment **PICSC-2025**:
```code
conda create -n PICSC-2025
```

- Activate the new environment:
```code
conda activate PICSC-2025
```

- Install python and scapy with conda:
```code
conda install python scapy
```

- Install pytest and pytest-mock with pip:
```code
pip install pytest pytest-mock
```

# Python packages used
## From Python Standard Library (preinstalled with python):
- os

## Packages installed with conda:
- python
- scapy
- pandas
- numpy
- scipy

## Packages installed with pip:
- pytest
- pytest-mock
- icecream (for debugging)
